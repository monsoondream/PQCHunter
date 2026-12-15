# 0006 Scan progress and port choice: implementation status

Last updated: 2026-12-15

Branch: `feature/0006-scan-progress` (from `develop` 26ced34). Committed locally, one commit per step; nothing is pushed (this machine cannot push).

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan, status and rollback written | Done | 2026-12-15. One fact was tested first: with nmap 7.94SVN on 60 addresses, the number of finished hosts in `scan.xml` stayed at 0 until the end of the run, so the plan shows the elapsed time only |
| 1 | The status line in `scripts/scan.sh` | Done | 2026-12-15, commit 7630bb0 |
| 2 | New cases in `scripts/scan-test.sh` | Done | commit 6f5e95c. 9 new checks; run against the old `scan.sh`, the two terminal checks fail |
| 3 | Docs (`network-scan.md`) | Done | commit f6b73a2 |
| 4 | Checks | Done | commit 5d9191e adds the container check: Ubuntu 24.04 (dash), Debian 12 (dash), Alpine 3.21 (BusyBox ash) and Rocky 9 (bash) all show and erase the line on a terminal and show none in a file; the earlier `--setup` checks pass too. Workspace tests (689), clippy, the fuzz crate check and clippy, shellcheck: clean. Ctrl-C and `kill -9` tried on a pseudo terminal: no process left |
| 5 | Review | Done | One adversarial review. Fixed: a trap for `kill` made the script wait for nmap before it ended (removed; a plain kill ends it at once, the helper stops within a second); Ctrl-C now ends by the signal itself, so a calling script sees an interrupt; the first tick can read 0:02, so the tests accept 0:01 or 0:02; the terminal tests are skipped where `script` is not the util-linux one; a clock set backwards shows 0:00; `date`'s stderr is silenced in the helper; the plan was corrected. Not changed: a stale status line may stay if the script is killed (documented) |
| 5b | Fix after the user's first real run | Done | The user's scan of a name that does not resolve showed `0:19 elapsedFailed to resolve ...`: nmap's own message was printed on the status line and the erase left the first part behind. Now nmap's stderr is kept in a temporary file on a terminal and written after the line is erased (a test for it; checked on a pseudo terminal with the real nmap and a name that does not resolve). The message file is removed on Ctrl-C, on a kill (the helper does it) and on a closed terminal; checked: no temp file left after Ctrl-C, SIGTERM or kill -9. Container check passed again on all four distributions |
| 5c | Time format | Done | The user asked whether `0:14` was kilometres or minutes. The unit is now written out: `14s elapsed`, then `2m 15s elapsed` (checked across the one-minute mark on a pseudo terminal: `59s`, `1m 0s`, `1m 1s`). Tests, guide and plan updated |
| 5d | `-p PORTS` (plan, section 9) | Done | 2026-12-15, at the user's request. Strict port-list check (numbers and upward ranges from 1 to 65535, or `-`), passed to nmap as one `-p` argument. `scan-test.sh`: the value reaches nmap, `-p -`, `-6` with `-p`, 18 bad values refused with nmap not run. Checked under dash, bash, BusyBox sh, mawk and BusyBox awk; the container check passed on Ubuntu, Debian, Alpine and Rocky (gawk); a real nmap scan of loopback scanned exactly the ports asked for |
| 6 | One real scan on a terminal, by hand | Not started | the user |
| 7 | Pull request into `develop` | Not started | the user |

## Open points

- A (the wording) and B (once a second): done as recommended.
