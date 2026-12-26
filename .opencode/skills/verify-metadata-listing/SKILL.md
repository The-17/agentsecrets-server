---
name: verify-metadata-listing
description: Verify workspace and project metadata API query budgets on the VM using synthetic authenticated requests.
---

# Verify metadata listing

## Launch

From this worktree, run `vm jobs` and inspect existing job exit files before starting another job. Use the project's isolated VM directory. Run `vm job -- bash scripts/verify-listing.sh`. Dependencies are installed by the VM lever. The script generates ephemeral test configuration and Django creates and destroys an in-memory SQLite database. Never copy environment files.

## Doctor

Run `git diff --check` locally. The VM script prints uptime, core count, and Django's system check result. Confirm the job exit code with one `vm wait JOB_ID` invocation.

## Drive

The test client traverses authenticated `/api/workspaces/` and `/api/projects/` routes, middleware, controllers and selectors. It verifies returned IDs, excludes invited memberships, and checks the dedicated billing resolver account through a mocked external boundary. Run `vm job -- env MEASURE_LISTING=1 bash scripts/verify-listing.sh` for the baseline comparison. Before that run, create `.perf/baseline.py` with `git show 328cc4d:apps/workspaces/selectors.py > .perf/baseline.py`. The harness checks its SHA-256 before loading it.

## Evidence

Retain `.vmwork-jobs/JOB_ID.log` and `.exit` on the VM. Baseline and candidate source hashes and query counts appear in the measurement output. Each side starts with an empty tier cache and an unset activity timestamp for the query comparison. Expected counts are 29 and 4 for 25 workspace rows. The optimized regular test enforces a four-query budget. Latency is diagnostic only on this VM because its observed clock is coarse. This is synthetic in-process API verification, not socket-level or PostgreSQL capacity proof.

## Cleanup

Django destroys the test database automatically. No persistent server is launched. Keep job evidence. Do not kill other agents' processes.
