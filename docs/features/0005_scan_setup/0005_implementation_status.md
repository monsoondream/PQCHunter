# 0005 Scan setup: implementation status

Last updated: 2026-12-13

Branch: `feature/0005-scan-setup` (from `develop` 487b702). Backup: local branch `backup/0005-before-scan-setup` at 487b702. Committed locally, one commit per step; nothing is pushed (this machine cannot push).

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan, status and rollback written | Revision 2 done; waiting for the user's review | 2026-12-11: first plan. Facts checked first: each nmap install command in a fresh container (Debian 12, Ubuntu 24.04, Rocky 9, RHEL UBI 9, openSUSE Leap 15.6, Alpine 3.21, Arch); `/dev/tty` with and without a terminal; GitHub's release list (formatted JSON, about 27 KB per release, 60 calls an hour without a login). 2026-12-12, revision 2 (the user's decisions): `--setup` never installs nmap; it checks it, recommends the install command, and shows nmap missing as a yellow warning; it installs only `nmap-to-cbom` |
| 1 | Newest-release fix (`install.sh`, signing action, `install-test.sh`) | Done | 2026-12-13, commit eee2cc8. Shared block in `install.sh`; `release_tags` reads the release list (30 releases, one API call) and `newest_tag` picks the highest plain `vX.Y.Z` (or `nmap-to-cbom-vX.Y.Z`). `latest` input in the signing action, `latest: false` in `converters.yml`, note in `development.md`. `install.sh` run for real: installs v0.0.3. **Must reach `main` before the converter's first release** |
| 2 | First converter release (by the user) | Not done: the user's step | needs step 1 on `main`: dry run of `converters.yml` by hand, then the tag `nmap-to-cbom-v1.0.0`, then publish the draft with "latest" unticked |
| 3 | `--setup`, report only (checks, recommendations, colours, exit codes) | Done | 2026-12-13, commit ed03c44 (with step 4: the two use the same functions). `scan-test.sh` has 18 new checks (no nmap, no scripts, nmap ok, no converter, named converter, usage errors, colour on a terminal, `NO_COLOR`, an apt-get hint) |
| 4 | `--setup` installs or updates `nmap-to-cbom` | Done | 2026-12-13, commit ed03c44. Checked by `scripts/setup-check.sh` against a stand-in for GitHub (a real musl converter build in a real release layout) in Ubuntu 24.04, Alpine 3.21 and Rocky 9: installs, updates 0.9.0, leaves 2.0.0, no terminal installs nothing, terminal answers n and y. The package command that `--setup` shows was run in each image and the second `--setup` said Ready. On Ubuntu a real scan of a local TLS server (443) gave scan.xml and a CBOM. **Not yet checked against a real GitHub release of the converter (step 2)** |
| 5 | Ship `pqchunter-scan` in the archives | Done | 2026-12-13, commit fd355b3. A local `build-release.sh` musl archive holds `pqchunter-scan` identical to `scripts/scan.sh`; `install.sh` installed it from a test archive, and still installs a release without it (v0.0.3) |
| 6 | Docs | Done | 2026-12-13: `network-scan.md` (short way first, tested nmap commands), `install.md`, `development.md`, the 0004 LLD note |
| 7 | Container check (`scripts/setup-check.sh`) | Done | passed 2026-12-13 (see step 4) |
| 8 | Review | Done | before-commit checks run: workspace tests, clippy, fuzz crate check and clippy, shellcheck of every script. An independent review found no data-loss or injection bug and 8 smaller points. Fixed: prereleases are skipped (the list is read in tag and prerelease pairs); a link in the converter archive is refused; the half-copied file is removed on failure; a normal user gets `~/.local/bin` when the folder of `pqchunter-cli` is not writable; `check_converter` split so every function is at or under complexity 5; two stale comments. Not changed: `--yes` without cosign installs after the checksum only, as `install.sh` does (a warning is printed); a fixed window of 30 releases; temp files after Ctrl-C |
| 9 | Pull request into `develop` | Not started | the user |

## Open points

- A and B (ship `scan.sh` as `pqchunter-scan`): done as planned, on the user's request to do step 5.
