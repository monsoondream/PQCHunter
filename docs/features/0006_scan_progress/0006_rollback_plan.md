# 0006 Scan progress: rollback plan

## Before starting

The work is on `feature/0006-scan-progress`, made from `develop` at 26ced34, one commit per step with the message `0006 step N: ...`:

```sh
git log --oneline --grep '^0006 step' 26ced34..HEAD   # every step commit
git show --stat <commit>                              # what one step changed
```

## Undo

The steps build on each other in `scripts/scan.sh` and its tests, so undo the feature as a whole. Revert every commit of the feature in one go, newest first:

```sh
git revert --no-commit $(git log --format=%H 26ced34..HEAD -- scripts docs/guides .gitignore)
git commit -m "0006: revert the scan status line and -p (<reason>)"
```

After that, `scripts/scan.sh`, `scripts/scan-test.sh`, `scripts/setup-check.sh`, `docs/guides/network-scan.md` and `.gitignore` are as in 26ced34; check with `git diff 26ced34 -- scripts docs/guides .gitignore` (no output), then run `scripts/scan-test.sh` and `scripts/install-test.sh`. The feature folder `docs/features/0006_scan_progress/` stays as the record.

**Only `-p`:** it was added last, but later commits (the review fixes) changed the same lines, so a plain revert of its commit conflicts. Take it out by hand instead: in `scripts/scan.sh` remove `valid_ports`, the `p` case of `getopts`, the port check after it, `${ports:+...}` in the "scanning" line and in the nmap command, and the usage lines; in `scripts/scan-test.sh` remove the `-p` cases; in `scripts/setup-check.sh` the port check; in `network-scan.md` the `-p` sentence.

## After a release

`pqchunter-scan` is in the release archive, so a released status line stays in that release. If it causes trouble there:

- **For one run:** send the messages to a file (`pqchunter-scan ... 2> scan.log`) or set `TERM=dumb`. Both turn the status line off.
- **For good:** revert as above and ship the next release. `install.sh` replaces `pqchunter-scan` with the new one.

Nothing else can need undoing: the feature installs nothing and changes no result. Its only file is a temporary file for nmap's messages on a terminal, which it removes; without `-p` the nmap command is the same as before.
