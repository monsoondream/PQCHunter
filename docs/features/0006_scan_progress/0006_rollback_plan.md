# 0006 Scan progress: rollback plan

## Before starting

The work is on `feature/0006-scan-progress`, made from `develop` at 26ced34, one commit per step with the message `0006 step N: ...`:

```sh
git log --oneline --grep '^0006 step' 26ced34..HEAD   # every step commit
git show --stat <commit>                              # what one step changed
```

## Undo

The feature is a small change to `scripts/scan.sh` (the status line and the `-p` option), its tests and two sentences of docs. The `-p` option can be undone on its own by reverting its commit (`0006 step 5d`). Undo it as a whole, newest commit first:

```sh
git revert --no-commit <step 3 commit> <step 2 commit> <step 1 commit>
git commit -m "0006: revert the scan status line (<reason>)"
```

| Step | Undo these first | Check after |
|---|---|---|
| 3 docs | none | |
| 2 tests | none | `scripts/scan-test.sh` passes |
| 1 the status line | 2 (its tests expect the line) | `scripts/scan-test.sh` passes; a scan on a terminal shows no status line |

## After a release

`pqchunter-scan` is in the release archive, so a released status line stays in that release. If it causes trouble there:

- **For one run:** send the messages to a file (`pqchunter-scan ... 2> scan.log`) or set `TERM=dumb`. Both turn the status line off.
- **For good:** revert as above and ship the next release. `install.sh` replaces `pqchunter-scan` with the new one.

Nothing else can need undoing: the feature writes no file, installs nothing and changes neither the nmap command nor the results.
