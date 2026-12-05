# 0002 SSH host key rating: implementation status

Last updated: 2026-12-05

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan written | Done | Facts read from the advisory and from OpenSSH at commit `ad8bbb1` and tags 7.4 to 10.6p2 |
| 0a | Plan audited and updated | Done | 11 findings fixed in the plan: command-line options and unit files; build options and distribution patches; private key files never opened; RSA bit count; post-quantum notes and advice text; failure cases (FIFO, size limit); one place for each thing; host certificates; sshd's own public key parsing; more tests; efficiency |
| 1 | Wiring questions; per-release facts | Not started | Tags between 8.0 and 10.3 still to check |
| 2 | User answers the open questions | Done | All five answered (user, 2026-12-05): `ssh-mldsa87-p384` = INTERIM with the possible confusions stated; host key files shown but NOT RATED (the private key is not opened); lowest OpenSSH version 8.0, confirmed on all 18 test images; P-521 NOT RATED; NOT RATED when the service adds command-line options |
| 3 | Key reader, tests, fuzz target | Not started | |
| 4 | `openssh.toml` v2; new table names | Not started | |
| 5 | Rating rules and summary note | Not started | |
| 6 | Wire discovery | Not started | |
| 7 | Distro check on 18 images | Not started | |
| 8 | Docs | Not started | |
| 9 | Full checks, fold | Not started | |

## Open questions

None.
