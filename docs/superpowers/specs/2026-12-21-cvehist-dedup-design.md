# Design — de-duplicate batched upsert records before `ON CONFLICT`, cut `swift-cve:2.0.1`

**Date:** 2026-12-21
**Status:** awaiting approval
**Size:** small change
**Source handoff:** `cvehist-dedup-stage1-handoff.md` (untracked, repo root) and its companion
`cvehist-duplicate-change-id-bug.md`.

## Intent / why

The NVD `/cvehistory` feed can emit the **same `cveChangeId` twice inside one fetch
window**. `save_cve_history_data()` in `src/load` collects change rows and writes them with a
batched `insert(VulnHistory).on_conflict_do_update(index_elements=['change_id'])`.
`vuln_history.change_id` is UNIQUE, and Postgres forbids a single
`ON CONFLICT (k) DO UPDATE` from acting on the same key `k` twice, so it raises
`CardinalityViolation` and the loader exits non-zero. Because `cvehist` is processed before
`cve`, this aborts the whole `load --data cve cvehist …` run.

Fix: collapse duplicate conflict-key rows (**last wins**) before the upsert, and ship it as
`swift-cve:2.0.1`.

Verified against HEAD `a1920aa` (tag `2.0.0`): all three keyed-upsert paths are structurally
identical — `save_cve_data` on `vuln_id` (`src/load:248`), `save_cve_history_data` on
`change_id` (`:294`), `save_cpe_data` on `name` (`:336`). So `cpe` carries the *same* latent
crash (its `name` index is unique; the feed can repeat it); `cve` is a no-op to de-dup (NVD
returns one row per CVE). Only `cvehist` has actually tripped it.

## Goals

- A `cvehist` load no longer raises `CardinalityViolation` when a `cveChangeId` repeats within a batch.
- The identical hardening is applied to `cve` and `cpe` (same pattern, same latent exposure).
- A **DB-free, never-skip** unit test proves the last-wins collapse.
- A **DB-backed integration test** (operator-run) proves the real `CardinalityViolation` is gone
  end-to-end against the built image + compose Postgres.
- Release paperwork prepared: CHANGELOG `2.0.1`, `.env` tag bump, feature-branch commit, `2.0.1` tag.

## Non-goals

- **Stage 2** (office-deployment repo: private-registry re-publish, `host_vars` tag/digest bump,
  `support-services.yml` / `load-fastcve-data.yml` runs). Tracked separately.
- `load --help` knob documentation (the other deferred task, `load-usage-handoff.md`).
- `save_vuln_cpes_data` (`src/load:200`) — it uses delete-then-`bulk_insert_mappings`, **not**
  `ON CONFLICT`, so it is a different mechanism and not the reported bug. Left alone.
- Any change to the upsert's update semantics.

## Anti-goals (failure even if it "technically works")

- Masking the duplicate with `ON CONFLICT DO NOTHING` (stops refreshing existing rows) or with a
  catch-and-retry-row-by-row (destroys batch throughput and ordering determinism).
- A regression test that `pytest.skip`s when Docker/app-deps are absent — the fix is a pure list
  transform and its gate must always run.
- Reintroducing hard-coded literals that break `tests/unit/test_load_wiring.py::test_no_hardcoded_literals_remain`.

## Constraints

- Standard library only; no new third-party dependency (matches `src/common/load_tuning.py`).
- Helper must import **without** alembic/sqlalchemy. `src/common/util.py` imports alembic at module
  top, so the helper gets its own stdlib-only module, not `util.py`.
- `src/load` has no extension and is not in the code index — read/edit it directly.
- Conventional Commits; commit on a **feature branch, not `main`**; message ends with
  `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.
- Do not `git add` the handoff/scratch files (`cvehist-*.md`, `load-usage-handoff.md`, `foo.sh`,
  `patch_metrics.py`, `backup/`).
- All Docker/registry steps (image build, push, any DB-backed test) are run by the operator, not from the session.

## Approaches considered

- **A — inline, `cvehist` only.** One dict-collapse line in `save_cve_history_data`. Smallest diff,
  fixes only the reported crash; to unit-test it without a DB you must lift it into a helper anyway.
- **B — shared helper, all three paths. ← chosen.** A pure `dedup_last(records, key)` applied at all
  three `ON CONFLICT` sites. Closes the identical latent bug in `cpe`, is a provable no-op where keys
  are already unique, matches the project's pure-helper + pure-unit-test pattern, and yields a DB-free
  never-skip test. Still a tiny, low-risk diff.

Rejected: `DO NOTHING`, catch-and-retry, per-batch-only de-dup (leaves cross-batch churn).

## The design (decided)

**New module `src/common/batch_dedup.py`:**

```python
def dedup_last(records, key):
    """Collapse records that share ``key`` (last wins).

    Required before a batched ``INSERT ... ON CONFLICT (key) DO UPDATE``, which
    Postgres forbids from touching one conflict key twice (CardinalityViolation).
    dict keeps the LAST value per key at the key's first-seen position, matching
    the DO UPDATE "last write wins" semantics.
    """
    return list({r[key]: r for r in records}.values())
```

Last-wins value, first-appearance order, no new deps. De-dup of `[]` is `[]`.

**Call sites in `src/load`** (import `from common.batch_dedup import dedup_last`):

- `save_cve_history_data`: `db_records = dedup_last(db_records, "change_id")` after the parse loop
  (`~:284`), **before** the `if not db_records:` guard (`:286`).
- `save_cve_data`: `db_records = dedup_last(db_records, "vuln_id")` after the parse loop
  (`~:242`), before `with appctx.db` (`:244`).
- `save_cpe_data`: `db_records = dedup_last(db_records, "name")` after the parse loop (`~:330`),
  before `with appctx.db` (`:332`).

`processed` **stays the pre-dedup (parsed) count** — each function captures `len(db_records)` before
`dedup_last` and returns that. (An earlier draft reported the post-dedup unique count; the adversarial
review found that `record_completed_workers` uses `processed` as the per-page stride for the resumable
fetch checkpoint, so shrinking it below `page_size` stalls the resume bookmark on an interrupted run.
Keeping the parsed count makes the whole change behaviour-preserving except for crash avoidance.) The
integration fixture therefore asserts `processed == 2` with exactly **one** stored row.

**Known limitation (accepted, not fixed):** in `save_cve_data`, `dedup_last` collapses the `Vuln`
list but not the parallel `db_records_cpes` list, so a CVE repeated within one page would leave
`vuln_cpes` holding the union of both occurrences. This is unreachable in practice (NVD returns one
record per CVE per response) and is not a regression (pre-fix that input crashed on the
`CardinalityViolation` before `save_vuln_cpes_data` ran). Left as-is to avoid speculative complexity.

**Tests:**

- New `tests/unit/test_load_dedup.py` (imports only the stdlib helper → never skips): repeated key
  collapses to one; last occurrence wins (surviving `data`/fields are the later row's);
  first-appearance order preserved; `[]`→`[]`; all three keys (`change_id`/`vuln_id`/`name`) behave.
  Uses the handoff's `DUP-0001` repro payload shape.
- Add to `tests/unit/test_load_wiring.py` a text assertion (via `LOAD_PATH.read_text()`, no import →
  never skips) that each of the three save functions calls `dedup_last(..., "<its key>")`.
- **DB-backed integration test, operator-run (needs Docker).** New `tests/unit/test_load_cvehist_integration.py`
  using the existing session-scoped `cli_runner` fixture (`docker compose up -d` / `down`). Because
  `CLIRunner.runcommand` is `shell=False` + regex-tokenized (no heredocs/pipes/stdin) and the `fastcve`
  container has no source mount, the test does two tokenizer-clean commands:
  1. `docker cp tests/fixtures/cvehist_dedup_check.py fastcve:/tmp/cvehist_dedup_check.py`
  2. `docker exec fastcve python /tmp/cvehist_dedup_check.py`

  then asserts `returncode == 0` and a `CVEHIST_DEDUP_OK` sentinel in stdout.

  New fixture `tests/fixtures/cvehist_dedup_check.py` runs **inside** the container (app-deps + DB
  present): `SourceFileLoader("loadmod", "/fastcve/load").load_module()` (side-effect-safe — `main()`
  is `__main__`-guarded), builds a two-row payload sharing `cveChangeId="DUP-0001"` but **differing in
  a non-key field** (e.g. `sourceIdentifier`), pre-cleans any `DUP-0001` row (idempotent), calls
  `save_cve_history_data`, then asserts: no exception, `processed == 2` (the parsed count, pre-dedup), exactly one `vuln_history`
  row for `DUP-0001`, and the surviving row holds the **last** record's value (proving last-wins);
  post-cleans the row; prints the sentinel and exits 0, else exits non-zero. No FK on `vuln_history.vuln_id`,
  so the absent `CVE-2026-52910` is fine.

  This test fails (red) on a pre-fix image and passes (green) on `2.0.1`, so it doubles as the true
  end-to-end regression. The operator runs it; the session does not run Docker.

**Release paperwork (session prepares; operator builds/pushes):**

- `CHANGELOG.md`: new `2.0.1` entry above `2.0.0` — "Fix: de-duplicate batched upsert records by
  conflict key before `ON CONFLICT … DO UPDATE` (`cvehist`/`cve`/`cpe`); the NVD `/cvehistory` feed
  can repeat a `cveChangeId` within one batch, which previously aborted the whole `load` run with a
  Postgres `CardinalityViolation`."
- `.env`: `FASTCVE_DOCKER_TAG="2.0.0"` → `"2.0.1"` (drives image name and baked `APP_VERSION`).
- Feature branch (proposed `fix/cvehist-dedup`); commit source + tests + CHANGELOG + `.env`; tag `2.0.1`.

**Build order (TDD):** write the failing `dedup_last` unit test → add the module → make it green →
wire the three call sites → wiring assertions green → full `pytest tests/unit -q` → CHANGELOG + `.env`
→ commit + tag. Then hand to operator for `docker compose build` / `push` and the optional DB-backed run.

## Left to the builder

- Exact assertion values/field names in `test_load_dedup.py` and the fixture, drawn from the repro payload.
- The feature branch name (proposed `fix/cvehist-dedup`).
