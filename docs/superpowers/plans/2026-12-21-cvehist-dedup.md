# cvehist De-duplication Fix + swift-cve:2.0.1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop the `cvehist` load aborting with a Postgres `CardinalityViolation` by de-duplicating batched upsert records (last wins) before every `ON CONFLICT … DO UPDATE` in `src/load`, and prepare the `swift-cve:2.0.1` release.

**Architecture:** A pure, stdlib-only helper `dedup_last(records, key)` collapses rows that share a conflict key, keeping the last occurrence. It is applied to all three keyed-upsert paths (`cvehist`/`change_id`, `cve`/`vuln_id`, `cpe`/`name`). DB-free unit + text-wiring tests gate it in-session; a Docker-based integration test (operator-run) proves the real crash is gone end-to-end against the built image.

**Tech Stack:** Python 3.11 standard library, existing SQLAlchemy, pytest, Docker Compose (operator-run only).

**Spec:** `docs/superpowers/specs/2026-12-21-cvehist-dedup-design.md`

## Global Constraints

- **Standard library only** in the helper; no new third-party dependency.
- The helper must import **without** alembic / sqlalchemy / app-deps, so its unit test never skips → it lives in its **own module** `src/common/batch_dedup.py`, **not** `src/common/util.py` (which imports alembic).
- `src/load` has **no file extension** and is not in the code index — read/edit it directly; tests import it via `SourceFileLoader`, never `import load`.
- **DB-free tests must never `pytest.skip`.** The in-session test gate is the four pure files only (the `*_search.py` tests require Docker via `cli_runner`):
  `pytest tests/unit/test_load_dedup.py tests/unit/test_load_wiring.py tests/unit/test_load_tuning.py tests/unit/test_load_config_files.py -q`
- **Commit on branch `fix/cvehist-dedup` (never `main`).** Conventional Commits. Every commit message ends with the trailer:
  `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`
- **Index hygiene:** tracked-file edits auto-stage in this harness. Before each commit, `git add` only the named files and verify `git diff --cached --name-only` shows exactly them. **Never stage** the handoff/scratch/process files: `cvehist-dedup-stage1-handoff.md`, `cvehist-duplicate-change-id-bug.md`, `load-usage-handoff.md`, `foo.sh`, `patch_metrics.py`, `backup/`, and everything under `docs/superpowers/`.
- **No Docker from the session; nothing pushed from the session.** `docker compose build`/`push`, and running the integration test, are operator steps. `git push` of the branch/tag is the operator's/user's call later.
- **Behavioural contract of `dedup_last`:** last value wins; first-appearance order preserved; `dedup_last([], key) == []`; a no-op (same contents) when keys are already unique.

## Review Focus

- **Cross-batch duplicates:** the dedup must run on the whole `db_records` list **before** the `batch_size` slicing loop, not inside it — otherwise a dup split across two 256-row batches survives. Pinned by call-site placement in Task 1 (dedup line precedes the `for batch in [...]` / guard) and the wiring assertion.
- **Last-wins, not first-wins:** the surviving row must carry the **last** occurrence's fields. A `reversed()` slip would invert it silently. Pinned by `test_collapses_duplicate_keys_last_wins` and `test_preserves_first_appearance_order` (Task 1) and the integration test's `source == "second"` assertion (Task 2).
- **Empty / all-unique input:** `dedup_last([], key) == []` (so cvehist's `if not db_records` guard still fires) and unique input is returned unchanged. Pinned by `test_empty_input_returns_empty` and `test_no_duplicates_is_identity_order_and_values` (Task 1).
- **`None` / missing key value:** call sites may pass `key` whose value is `None` (e.g. `cpeName` absent); `dedup_last` must treat `None` as an ordinary collapsible key, not raise. Pinned by `test_none_key_collapses` (Task 1).
- **`processed` count change:** `processed` stays the **pre-dedup parsed** count (captured before `dedup_last`), because `record_completed_workers` uses it as the per-page resume stride — de-dup must not shrink it. Pinned by the integration test asserting `processed == 2` with exactly one stored row for the 2-row `DUP-0001` payload (Task 2).

---

### Task 1: `dedup_last` helper + wire into the three save paths

**Files:**
- Create: `src/common/batch_dedup.py`
- Create: `tests/unit/test_load_dedup.py`
- Modify: `src/load` (import after line 37; three call sites)
- Modify: `tests/unit/test_load_wiring.py` (add one text-wiring test)

**Interfaces:**
- Produces: `dedup_last(records, key) -> list` in `common.batch_dedup` — collapses records sharing `records[i][key]`; last occurrence's value wins; first-appearance order preserved; `[] -> []`. Imported in `src/load` as `from common.batch_dedup import dedup_last` and called `dedup_last(db_records, "<key>")`.

- [ ] **Step 1: Create the branch**

Run: `git checkout -b fix/cvehist-dedup`
Verify: `git branch --show-current` prints `fix/cvehist-dedup`.

- [ ] **Step 2: Write the failing unit tests** in `tests/unit/test_load_dedup.py`

```python
from common.batch_dedup import dedup_last


def test_collapses_duplicate_keys_last_wins():
    records = [
        {"change_id": "DUP", "source": "first"},
        {"change_id": "DUP", "source": "second"},
    ]
    result = dedup_last(records, "change_id")
    assert len(result) == 1
    assert result[0]["source"] == "second"


def test_preserves_first_appearance_order():
    records = [
        {"k": "a", "n": 1},
        {"k": "b", "n": 2},
        {"k": "a", "n": 3},
        {"k": "c", "n": 4},
    ]
    result = dedup_last(records, "k")
    assert [r["k"] for r in result] == ["a", "b", "c"]
    assert result[0]["n"] == 3  # "a" keeps the last occurrence


def test_empty_input_returns_empty():
    assert dedup_last([], "change_id") == []


def test_no_duplicates_is_identity_order_and_values():
    records = [{"k": "a"}, {"k": "b"}, {"k": "c"}]
    assert dedup_last(records, "k") == records


def test_all_three_keys():
    for key in ("change_id", "vuln_id", "name"):
        records = [{key: "x", "v": 1}, {key: "x", "v": 2}]
        out = dedup_last(records, key)
        assert len(out) == 1 and out[0]["v"] == 2


def test_none_key_collapses():
    records = [{"name": None, "v": 1}, {"name": None, "v": 2}]
    out = dedup_last(records, "name")
    assert len(out) == 1 and out[0]["v"] == 2
```

- [ ] **Step 3: Run the unit tests — verify they fail**

Run: `pytest tests/unit/test_load_dedup.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'common.batch_dedup'`.

- [ ] **Step 4: Implement `dedup_last` in `src/common/batch_dedup.py`**

```python
"""Collapse duplicate conflict-key rows before a batched upsert.

A batched ``INSERT ... ON CONFLICT (key) DO UPDATE`` is rejected by Postgres
(``CardinalityViolation``) when two proposed rows share the conflict key. The
``load`` command's upsert paths build their row lists from feeds that can repeat
a key within one fetch window, so they must collapse duplicates first.

Standard library only -- importable without the loader's heavy dependencies.
"""


def dedup_last(records, key):
    """Return ``records`` with rows sharing ``records[i][key]`` collapsed.

    The **last** occurrence of a key wins (matching ``DO UPDATE`` "last write
    wins"); surviving rows keep their **first-appearance** order. ``dedup_last``
    of an empty list is an empty list, and a list whose keys are already unique
    is returned unchanged.
    """
    return list({r[key]: r for r in records}.values())
```

- [ ] **Step 5: Run the unit tests — verify they pass**

Run: `pytest tests/unit/test_load_dedup.py -q`
Expected: PASS (6 passed).

- [ ] **Step 6: Write the failing wiring assertion** — append to `tests/unit/test_load_wiring.py`

```python
def test_dedup_wired_into_save_functions():
    text = LOAD_PATH.read_text()
    assert "from common.batch_dedup import dedup_last" in text
    assert 'dedup_last(db_records, "change_id")' in text
    assert 'dedup_last(db_records, "vuln_id")' in text
    assert 'dedup_last(db_records, "name")' in text
```

- [ ] **Step 7: Run the wiring test — verify it fails**

Run: `pytest tests/unit/test_load_wiring.py::test_dedup_wired_into_save_functions -q`
Expected: FAIL (assertion — the literals are not yet in `src/load`).

- [ ] **Step 8: Edit `src/load` — add the import and the three dedup calls**

Import (after the existing `load_tuning` import):
```
from common.load_tuning import resolve_load_tuning, LoadTuning, LoadTuningError, DEFAULTS
```
→
```
from common.load_tuning import resolve_load_tuning, LoadTuning, LoadTuningError, DEFAULTS
from common.batch_dedup import dedup_last
```

`save_cve_history_data` — insert before the empty-records guard:
```
        db_records.append(cve_record)

    if not db_records:
```
→
```
        db_records.append(cve_record)

    db_records = dedup_last(db_records, "change_id")

    if not db_records:
```

`save_cve_data` — insert before the DB session block (anchor on `insert(Vuln)`):
```
    with appctx.db as session:
        for batch in [db_records[i:i + TUNING.batch_size] for i in range(0, len(db_records), TUNING.batch_size)]:
            insert_cmd = insert(Vuln).values(batch)
```
→
```
    db_records = dedup_last(db_records, "vuln_id")

    with appctx.db as session:
        for batch in [db_records[i:i + TUNING.batch_size] for i in range(0, len(db_records), TUNING.batch_size)]:
            insert_cmd = insert(Vuln).values(batch)
```

`save_cpe_data` — insert before the DB session block (anchor on `insert(Cpe)`):
```
    with appctx.db as session:
        for batch in [db_records[i:i + TUNING.batch_size] for i in range(0, len(db_records), TUNING.batch_size)]:
            insert_cmd = insert(Cpe).values(batch)
```
→
```
    db_records = dedup_last(db_records, "name")

    with appctx.db as session:
        for batch in [db_records[i:i + TUNING.batch_size] for i in range(0, len(db_records), TUNING.batch_size)]:
            insert_cmd = insert(Cpe).values(batch)
```

- [ ] **Step 9: Run the full DB-free gate — verify all pass**

Run: `pytest tests/unit/test_load_dedup.py tests/unit/test_load_wiring.py tests/unit/test_load_tuning.py tests/unit/test_load_config_files.py -q`
Expected: no failures. The text-based tests must PASS — the six `test_load_dedup` tests, the new `test_dedup_wired_into_save_functions`, and the pre-existing `test_no_hardcoded_literals_remain`. The `_import_loadmod()`-based tests (`test_tuning_defaults_at_import`, `test_main_resolves_tuning`, and any in `test_load_config_files.py`) PASS if the loader's app deps are importable on the host, else `pytest.skip` — a skip here is acceptable, a failure is not.

- [ ] **Step 10: Commit**

```bash
git add src/common/batch_dedup.py tests/unit/test_load_dedup.py src/load tests/unit/test_load_wiring.py
git diff --cached --name-only   # must list exactly those 4 files, no strays
git commit -m "$(cat <<'EOF'
fix(load): de-duplicate records before ON CONFLICT upsert

NVD feeds can repeat a conflict key within one batch (observed: the
/cvehistory feed emitting the same cveChangeId twice), and a batched
INSERT ... ON CONFLICT (key) DO UPDATE then aborts the whole load with a
Postgres CardinalityViolation. Collapse duplicates (last wins) via a new
stdlib-only dedup_last helper before every keyed upsert in save_cve_history_data
(change_id), save_cve_data (vuln_id) and save_cpe_data (name).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
EOF
)"
```

---

### Task 2: DB-backed integration test (operator-run)

**Files:**
- Create: `tests/fixtures/cvehist_dedup_check.py`
- Create: `tests/unit/test_load_cvehist_integration.py`

**Interfaces:**
- Consumes: `dedup_last` wired into `save_cve_history_data` (Task 1); the session-scoped `cli_runner` fixture (`tests/conftest.py`); `VulnHistory` from `db.tables`; `/fastcve/load` inside the running `fastcve` image. No FK on `vuln_history.vuln_id`, so an absent CVE id is fine; only `change_id` is UNIQUE.

- [ ] **Step 1: Create the in-container fixture** `tests/fixtures/cvehist_dedup_check.py`

```python
"""Run INSIDE the fastcve container. Proves the cvehist de-dup prevents a
Postgres CardinalityViolation on a repeated change_id and that last-wins holds.
Prints the sentinel CVEHIST_DEDUP_OK on success; exits non-zero otherwise.
"""
from importlib.machinery import SourceFileLoader

loadmod = SourceFileLoader("loadmod", "/fastcve/load").load_module()
from db.tables import VulnHistory

CHANGE_ID = "DUP-0001"
payload = {
    "cveChanges": [
        {"change": {"cveChangeId": CHANGE_ID, "cveId": "CVE-2026-52910",
                    "eventName": "CVE Modified", "sourceIdentifier": "first",
                    "created": "2026-12-09T07:23:41.927"}},
        {"change": {"cveChangeId": CHANGE_ID, "cveId": "CVE-2026-52910",
                    "eventName": "CVE Modified", "sourceIdentifier": "second",
                    "created": "2026-12-09T07:23:41.927"}},
    ],
    "startIndex": 0, "totalResults": 2,
}

appctx = loadmod.generic.ApplicationContext()


def _purge():
    with appctx.db as session:
        session.query(VulnHistory).filter(VulnHistory.change_id == CHANGE_ID).delete()


_purge()
try:
    result = loadmod.save_cve_history_data(appctx, payload)
    # processed counts parsed rows (pre-dedup, for resume accounting): both records
    # are parsed, so processed == 2; exactly one survives the change_id de-dup below.
    assert result["processed"] == 2, f"processed={result['processed']!r}"
    with appctx.db as session:
        rows = session.query(VulnHistory).filter(VulnHistory.change_id == CHANGE_ID).all()
        assert len(rows) == 1, f"expected 1 row, got {len(rows)}"
        assert rows[0].source == "second", f"last-wins failed: source={rows[0].source!r}"
finally:
    _purge()

print("CVEHIST_DEDUP_OK")
```

- [ ] **Step 2: Create the integration test** `tests/unit/test_load_cvehist_integration.py`

```python
def test_cvehist_dedup_no_cardinality_violation(cli_runner):
    """Run the in-container fixture against compose Postgres (needs Docker).

    cli_runner.runcommand is shell=False + regex-tokenized, and the fastcve
    container has no source mount, so copy the fixture in, then exec it.
    """
    cp = cli_runner.runcommand(
        "docker cp tests/fixtures/cvehist_dedup_check.py fastcve:/tmp/cvehist_dedup_check.py")
    assert cp.returncode == 0, cp.stdout
    run = cli_runner.runcommand("docker exec fastcve python /tmp/cvehist_dedup_check.py")
    assert run.returncode == 0, run.stdout
    assert "CVEHIST_DEDUP_OK" in run.stdout
```

- [ ] **Step 3: In-session syntax check (no Docker)**

Run: `python -m py_compile tests/fixtures/cvehist_dedup_check.py tests/unit/test_load_cvehist_integration.py`
Expected: exit 0, no output. (The fixture's in-container imports resolve only inside the image; `py_compile` checks syntax only.)

- [ ] **Step 4: In-session collectability check (no Docker triggered)**

Run: `pytest tests/unit/test_load_cvehist_integration.py --collect-only -q`
Expected: `1 test collected` (or equivalent), and **no** `docker compose up` line — collection does not invoke the session fixture.

- [ ] **Step 5: Operator verification (needs Docker — NOT run in session)**

After building the fixed image (Task 3 note), the operator runs from the repo root:
`pytest tests/unit/test_load_cvehist_integration.py -q`
Expected: PASS (sentinel present). Against a **pre-fix** image the same test FAILs with `CardinalityViolation` — that red→green is the end-to-end regression proof.

- [ ] **Step 6: Commit**

```bash
git add tests/fixtures/cvehist_dedup_check.py tests/unit/test_load_cvehist_integration.py
git diff --cached --name-only   # exactly those 2 files
git commit -m "$(cat <<'EOF'
test(load): add DB-backed cvehist de-dup regression test

Copies an in-container fixture into the running fastcve container and execs
it against compose Postgres: a two-row payload sharing one change_id must
upsert without a CardinalityViolation, collapse to a single row, and keep the
last record's value. Operator-run (needs Docker); red on a pre-fix image.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
EOF
)"
```

---

### Task 3: Release paperwork — CHANGELOG + `.env` bump + tag

**Files:**
- Modify: `CHANGELOG.md` (new `[2.0.1]` entry above `[2.0.0]`)
- Modify: `.env` (`FASTCVE_DOCKER_TAG` `2.0.0` → `2.0.1`)

- [ ] **Step 1: Add the `2.0.1` CHANGELOG entry** — insert immediately above `## [2.0.0] - 2026-12-15`

```
## [2.0.0] - 2026-12-15
```
→
```
## [2.0.1] - 2026-12-21

### Fixed
- De-duplicate batched upsert records by their conflict key before
  `INSERT … ON CONFLICT (key) DO UPDATE` in the `load` command
  (`cvehist`/`change_id`, `cve`/`vuln_id`, `cpe`/`name`). The NVD `/cvehistory`
  feed can repeat a `cveChangeId` within one batch, which Postgres rejects with a
  `CardinalityViolation`; this previously aborted the entire `load` run before any
  dataset loaded. Collapsing duplicates (last value wins) also hardens the
  identical `cve` / `cpe` upsert paths against the same latent failure.

## [2.0.0] - 2026-12-15
```

- [ ] **Step 2: Bump the image tag in `.env`**

```
FASTCVE_DOCKER_TAG="2.0.0"
```
→
```
FASTCVE_DOCKER_TAG="2.0.1"
```

- [ ] **Step 3: Verify the staged set**

Run: `git add CHANGELOG.md .env && git diff --cached --name-only`
Expected: exactly `CHANGELOG.md` and `.env`.

- [ ] **Step 4: Commit**

```bash
git commit -m "$(cat <<'EOF'
chore(release): swift-cve 2.0.1

Point release carrying the cvehist/cve/cpe upsert de-duplication fix. Bumps
FASTCVE_DOCKER_TAG to 2.0.1 (drives the image tag and baked APP_VERSION).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
EOF
)"
```

- [ ] **Step 5: Tag the release commit (local, not pushed)**

Run: `git tag 2.0.1`
Verify: `git tag --list 2.0.1` prints `2.0.1`; `git log --oneline -4` shows the three new commits on `fix/cvehist-dedup`.

- [ ] **Step 6: Hand off to the operator** (no session Docker, nothing pushed)

Report to the user that the branch `fix/cvehist-dedup` holds the fix + tests + release bump and the local `2.0.1` tag, and that the remaining steps are theirs to run on the host:
1. `docker compose build fastcve` → produces `ghcr.io/binary-raven/swift-cve:2.0.1` (baked `APP_VERSION=2.0.1`).
2. `pytest tests/unit/test_load_cvehist_integration.py -q` → expect PASS (and, if they want the red proof, run it once against the old image first).
3. `docker push ghcr.io/binary-raven/swift-cve:2.0.1`; capture the RepoDigest (`docker inspect --format '{{index .RepoDigests 0}}' ghcr.io/binary-raven/swift-cve:2.0.1`) for Stage 2.
4. `git push` the branch and the `2.0.1` tag when satisfied (and decide merge-to-`main` vs PR).

Stage 2 (office-deployment repo) is out of scope for this plan.
