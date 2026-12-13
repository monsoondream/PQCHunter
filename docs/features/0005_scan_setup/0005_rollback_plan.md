# 0005 Scan setup: rollback plan

## Before starting

The starting point is saved in a local backup branch, which is never pushed:

```sh
git branch backup/0005-before-scan-setup 487b702
```

The work is on `feature/0005-scan-setup`, one commit per step, with the message `0005 step N: ...`:

```sh
git log --oneline --grep '^0005 step' backup/0005-before-scan-setup..HEAD   # every step commit
git show --stat <commit>                                                     # what one step changed
```

## Undo one step

```sh
git revert --no-commit <commit of the step>
git checkout HEAD -- docs/features/0005_scan_setup/0005_implementation_status.md   # keep today's status
# in the status file, the step's row says "Reverted" and why
git add -u && git commit -m "0005: revert step N (<reason>)"
```

Undo later steps first. Steps 3 and 4 (and the check script of step 7) are one commit, `ed03c44`, so they are undone together:

| Commit | Steps | Undo these first | Check after |
|---|---|---|---|
| `d2bcac0` | 8 review fixes | none | the review fixes are gone; the tests still pass |
| `ed28b71` | 6 docs | none | |
| `fd355b3` | 5 ship `pqchunter-scan` | 8 (it edits `install.sh` and `scan.sh`) | the archive holds `pqchunter-cli`, the rule packs, LICENSE, NOTICE and README.md only |
| `ed03c44` | 3, 4 `--setup` and 7 `setup-check.sh` | 8, 5, 6 | `scan.sh` is the plain scan again; `scripts/scan-test.sh` passes |
| `eee2cc8` | 1 newest-release fix and `install-test.sh` | 8, 5, 3 and 4 (they use the shared block), then 6 | `install.sh` in a container installs the newest `v` release; CI passes |

## Undo outside the code

**`install.sh` breaks.** It is downloaded from `main`, so reverting step 1 on `main` fixes it for everyone at once. Until then, `PQCHUNTER_VERSION=v0.0.3` installs a given release without the lookup.

**A converter release became "latest" by mistake.**
1. On the Releases page, open the newest `vX.Y.Z` release and click Edit.
2. Tick "Set as the latest release" and click "Update release".

`install.sh` from step 1 on doesn't depend on this. It matters for older copies of `install.sh` and for people reading the Releases page.

**A converter release is bad.** Edit it and click "Save as draft". Drafts are hidden from the release list, so `--setup` falls back to the previous converter release; with none, it says the converter isn't available. Don't delete the tag: the signature identity points at it.

**`pqchunter-scan` in a release is broken.** A scan still works with the three commands in `network-scan.md`. Fix it in the next release. `install.sh` installs it only when the archive has it, so a release without it is fine.

**What `--setup` installed.** Only `nmap-to-cbom`, one file: delete it from the folder `--setup` named. `--setup` never installs or changes nmap or anything else on the system.

## Clean up after the feature is merged

```sh
git branch -D backup/0005-before-scan-setup
```
