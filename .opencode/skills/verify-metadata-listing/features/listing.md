# Metadata listings

## Acceptance

Verified means authenticated listing returns the expected workspace and project IDs within four database queries. Validation and customer value are inferred from removing redundant database reads during workspace navigation. Team acceptance requires preserving tier resolution and membership exclusion. The implementation should reuse already loaded rows without adding a cache.

## Sub-features

Workspace membership listing, tier display from the dedicated billing account, and project listing across active memberships.

## How to get to it (user POV)

An authenticated client calls `GET /api/workspaces/` or `GET /api/projects/`.

## Driving it with Django test client

Run `vm job -- bash scripts/verify-listing.sh` and then one `vm wait JOB_ID`. Enable `MEASURE_LISTING=1` as documented in the parent skill to compare against the pinned baseline.

## Gotchas

The first successful request stamps user activity. Reset that synthetic timestamp before comparing query counts. The resolver is disabled by test settings except for the explicit billing mock. This harness does not validate production network or database latency. The VM clock has produced zero-duration medians, so latency output is diagnostic only.
