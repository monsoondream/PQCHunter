# 0005 Scan setup: implementation status

Last updated: 2026-12-12

Branch: `feature/0005-scan-setup` (from `develop` 487b702). Backup: local branch `backup/0005-before-scan-setup` at 487b702. Nothing is committed or pushed yet.

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan, status and rollback written | Revision 2 done; waiting for the user's review | 2026-12-11: first plan. Facts checked first: each nmap install command in a fresh container (Debian 12, Ubuntu 24.04, Rocky 9, RHEL UBI 9, openSUSE Leap 15.6, Alpine 3.21, Arch); `/dev/tty` with and without a terminal; GitHub's release list (formatted JSON, about 27 KB per release, 60 calls an hour without a login). 2026-12-12, revision 2 (the user's decisions): `--setup` never installs nmap; it checks it, recommends the install command, and shows nmap missing as a yellow warning; it installs only `nmap-to-cbom` |
| 1 | Newest-release fix (`install.sh`, signing action, `install-test.sh`) | Not started | must reach `main` before step 2 |
| 2 | First converter release (by the user) | Not started | needs step 1 on `main` |
| 3 | `--setup`, report only (checks, recommendations, colours, exit codes) | Not started | |
| 4 | `--setup` installs or updates `nmap-to-cbom` | Not started | needs step 2 |
| 5 | Ship `pqchunter-scan` in the archives | Not started | waits for the user's answer on point A |
| 6 | Docs | Not started | |
| 7 | Container check (`scripts/setup-check.sh`) | Not started | needs step 2 |
| 8 | Review | Not started | |
| 9 | Pull request into `develop` | Not started | the user |

## Open points

- A: ship `scan.sh` as `pqchunter-scan` in the release archives (plan, 8).
- B: the command name `pqchunter-scan`.
