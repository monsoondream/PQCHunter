# 0006 Scan progress: implementation status

Last updated: 2026-12-15

Branch: `feature/0006-scan-progress` (from `develop` 26ced34). Nothing is committed or pushed yet.

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan, status and rollback written | Done; waiting for the user's review | 2026-12-15. One fact was tested first: with nmap 7.94SVN on 60 addresses, the number of finished hosts in `scan.xml` stayed at 0 until the end of the run, so the plan shows the elapsed time only |
| 1 | The status line in `scripts/scan.sh` | Not started | |
| 2 | New cases in `scripts/scan-test.sh` | Not started | |
| 3 | Docs (`network-scan.md`) | Not started | |
| 4 | Checks (shellcheck, `install-test.sh`, `scan-test.sh`, `setup-check.sh`) | Not started | |
| 5 | Review | Not started | |
| 6 | One real scan on a terminal, by hand | Not started | the user |
| 7 | Pull request into `develop` | Not started | the user |

## Open points

- A: the wording of the line.
- B: once a second, or every 5 seconds.
