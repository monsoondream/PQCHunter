# 0001 HAProxy support: implementation status

Last updated: 2026-12-05

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan written | Done | `0001_implementation_plan.md` |
| 1 | Check the facts against HAProxy's docs and source, per version | Not started | |
| 2 | Ask the user for the lowest version covered | Not started | Proposed: 2.2 |
| 3 | Write `haproxy.toml` v2 (facts, settings, samples) | Not started | |
| 4 | Write the reader and the engine changes | Not started | |
| 5 | Wire discovery (whole system, `--root`, named file) | Not started | |
| 6 | Add HAProxy to `distro-check.sh`; run all 17 images | Not started | |
| 7 | Real handshake tests in containers | Not started | |
| 8 | Docs and LLD rows | Not started | |
| 9 | Full tests and lints, then fold into "PQCHunter 0.0.1" | Not started | |

## Open questions

- Lowest HAProxy version covered (see the plan).
