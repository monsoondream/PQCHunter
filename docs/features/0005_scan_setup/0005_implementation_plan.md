# 0005 Scan setup: implementation plan

Date: 2026-12-12 (revision 2). Branch: `feature/0005-scan-setup` (from `develop` 487b702). Backup: local branch `backup/0005-before-scan-setup` at 487b702.

## 1. Goal

A simple way to get what a network scan needs, only for the people who scan:

1. **`install.sh` installs only PQCHunter.** It asks nothing new and installs no other tool.
2. **`scan.sh --setup` checks what a scan needs.** It installs or updates `nmap-to-cbom` (after asking). nmap it only checks: if nmap isn't in `PATH`, it shows a warning in its own colour and recommends how to install it. It never installs nmap and never runs `sudo`. nmap may be installed somewhere else, which the user takes care of.

## 2. What ships where

| File | Comes from | Installed by |
|---|---|---|
| `pqchunter-cli` and the rule packs | the PQCHunter release archive | `install.sh` (as today) |
| `pqchunter-scan` (which is `scripts/scan.sh`) | the PQCHunter release archive (new; Linux and macOS archives only) | `install.sh`, next to `pqchunter-cli`, when the archive has it (see 8, point A) |
| `nmap-to-cbom` | the converter's own release (`nmap-to-cbom-vX.Y.Z`) | `pqchunter-scan --setup` |
| `nmap` | the user's system | the user; `--setup` only checks it and recommends |

Windows is unchanged: `scan.sh` doesn't run there, and the guide's steps by hand stay.

## 3. `--setup`

### 3.1 Forms

```
pqchunter-scan --setup          check, show, ask once about nmap-to-cbom, then do it
pqchunter-scan --setup --yes    the same without the question (for scripts and test containers)
```

- **The question is asked only when a person is at a terminal.** The script decides this by trying to open `/dev/tty`. A check that `/dev/tty` exists is not enough: it is true even in CI and Docker builds, where opening it fails (tested).
- **With no terminal and no `--yes`,** it only reports and installs nothing. The default answer is No.
- **The only thing `--setup` ever installs is `nmap-to-cbom`.** It never runs `sudo` or a package manager.
- **A normal scan never installs anything.** A missing tool stops it with a pointer: "run: pqchunter-scan --setup".

### 3.2 What it checks

One GitHub API call (the release list) gives the newest `vX.Y.Z` and the newest `nmap-to-cbom-vX.Y.Z`.

| Tool | Checked | What `--setup` does |
|---|---|---|
| `pqchunter-cli` | in `PATH`? its version, against the newest PQCHunter release; at least 0.0.3, the first that reads CycloneDX | only reports; when it's missing, too old, or a newer one exists, it prints the `install.sh` command |
| `nmap-to-cbom` | in `PATH`? its version (`--version`), against the newest converter release | installs it, or updates an older one, after asking. A newer one (your own build) is left alone, and so is the program `NMAP_TO_CBOM` names: it is only reported |
| `nmap` | in `PATH`? its version; the 3 scripts a scan needs (`nmap --script-help ...`, which sends nothing over the network) | **only checks.** Missing: a warning plus the install command for this system (3.3), and "if nmap is installed in another folder, add that folder to PATH". Scripts missing: a warning with how to add them. No version check: the converter's tests cover nmap 7.4 to 7.993 |

### 3.3 The recommended nmap command

The command is printed, never run. It's picked by which package manager the system has, and it never prints `sudo` for root. The commands were checked in fresh containers on 2026-12-11:

| Found | Printed | Why this form |
|---|---|---|
| `apt-get` | `sudo apt-get update && sudo apt-get install nmap` | without `update`, a fresh Ubuntu 24.04 says "Unable to locate package nmap" |
| `dnf` or `yum` | `sudo dnf install nmap` | Rocky 9 and RHEL UBI 9: 3 of 3 scripts |
| `zypper` | `sudo zypper install nmap` | openSUSE Leap 15.6: 3 of 3 |
| `apk` | `sudo apk add nmap nmap-scripts` | Alpine 3.21: with `nmap` alone, 0 of 3 scripts |
| `pacman` | `sudo pacman -Syu nmap` | a fresh `pacman -S nmap` fails, and `-Sy` alone is a partial upgrade, which Arch warns against |
| `brew` (macOS) | `brew install nmap` | |
| none of these | "install nmap with your package manager, or from https://nmap.org/download.html" | |

nmap is installed but the scripts are missing: on Alpine it prints `sudo apk add nmap-scripts`; elsewhere, "install your system's nmap scripts package".

### 3.4 Output and colour

```
What a network scan needs:
  pqchunter-cli  0.0.3   newest 0.0.3   ok
  nmap-to-cbom   none    newest 1.0.0   not installed
  nmap           none                   warning: nmap is not in PATH
      Install it:  sudo apt-get update && sudo apt-get install nmap
      If nmap is installed in another folder, add that folder to PATH.
Install nmap-to-cbom 1.0.0 to /home/me/.local/bin? [y/N]
```

| Colour | Used for |
|---|---|
| green | `ok` |
| **yellow** | every `warning:` line: nmap not in `PATH`; nmap scripts missing; `pqchunter-cli` missing, too old or with a newer release; newest versions unknown (no internet, or GitHub's limit) |
| red | `error:` lines, when setup's own work fails: a download, the checksum, the signature, or a folder it can't write to |

- **Plain colours, not bold.** `pqchunter-cli` paints its verdicts in **bold** colours (FAIL red, INTERIM yellow, PASS green). A setup warning in plain yellow is a slightly different colour, so it isn't mistaken for a verdict.
- **The same colour rules as `pqchunter-cli`:** colour only when the output is a terminal, `NO_COLOR` is unset or empty, and `TERM` isn't `dumb`.
- **Without colour, the text is the same, byte for byte.** The words `ok`, `warning:` and `error:` always carry the meaning.
- **The report goes to stdout,** because it is what `--setup` was asked for.

**Exit codes:**
- **0:** a scan can run: `pqchunter-cli` 0.0.3 or newer, `nmap-to-cbom`, and nmap with its 3 scripts are all in `PATH`. An older converter that you chose not to update still counts as ready.
- **2:** something a scan needs is still missing (nmap, for example), or the usage was wrong. This is the same code `scan.sh` already uses for a missing program.

So `pqchunter-scan --setup --yes && pqchunter-scan <target>` works in scripts.

### 3.5 Installing `nmap-to-cbom`

- **Which build:**
  - Linux (and ESXi) on x86_64 or aarch64: the static `musl` build, which runs on any Linux;
  - macOS on Apple Silicon (also from a Rosetta shell): `aarch64-apple-darwin`;
  - anything else: an `error:` line saying to build it from source (`converters/nmap`).
- **Checks:** the same as `install.sh` does for `pqchunter-cli`:
  - the SHA-256 checksum, always;
  - the cosign signature when cosign is installed, with the converter's own signing identity: `converters.yml@refs/tags/nmap-to-cbom-v…`;
  - `PQCHUNTER_REQUIRE_COSIGN=1` works here too.
- **Where it goes:**
  - an update replaces the installed one in its own folder;
  - a new install goes into the folder of `pqchunter-cli`;
  - otherwise it goes into `~/.local/bin`, or `/usr/local/bin` as root.

  If that folder isn't writable, setup prints an `error:` line and the way out: run it as a user who can write there. If the folder isn't in `PATH`, it prints a `warning:`.
- **Safe replacement:** setup copies the new file next to the old one, then moves it into place, so a failed download leaves the old one as it was. Only the program is installed.

### 3.6 Finding the newest release (also fixes `install.sh`)

Today `install.sh` asks GitHub for its "latest" release. The converter is released in the same repository and would become "latest" when published, because GitHub ticks that box by default. `install.sh` would then fail for everyone. New rule, shared by both scripts:
- **Read the release list,** never tags. A tag can exist before its release does: `v0.0.3` did, on 2026-12-11, while signing failed.
- **Accept only `vX.Y.Z` (or `nmap-to-cbom-vX.Y.Z`),** so a future `-rc` tag is never picked.
- **Take the highest version, not the newest-made one.**
- **Prereleases are skipped.** Each release has its `tag_name` before its `prerelease`, so the two are read in pairs (`grep -o`, then `awk`). It works whether GitHub sends the list on many lines or on one.
- **Mark converter releases as not "latest" when they are created,** via a `latest` input to the shared signing action that `converters.yml` sets to false. GitHub may drop that setting for a draft, so the release steps in `development.md` also say to untick "Set as the latest release" when publishing a converter draft. `install.sh` does not depend on either: it ignores "latest".

`install.sh` is downloaded from `main`, so this fix works once it is on `main`. It must be there before the first converter release is published.

### 3.7 Shared code (written once, checked identical)

`install.sh` runs through `curl | sh`, so it can't load another file. The functions both scripts need sit in one marked block, copied into both files:
- `fetch`
- `sha256_check`
- `signature_check` (given the workflow file and tag prefix)
- `newest_version`
- `version_lt`, which `install.sh` already has for glibc

A new `scripts/install-test.sh` (run in CI) does two jobs:
1. It fails when the two blocks differ, so they can't drift apart.
2. It loads the block and tests these functions directly, with no network and no test switches in the scripts.

## 4. Steps

Each step is one commit, `0005 step N: ...`. Every function stays at complexity 5 or below; the nmap commands are a small table read in a loop, not a long `case`.

| # | Step | Done when |
|---|---|---|
| 0 | Plan, status and rollback (revision 2); the user reviews them | the user agrees, including points A and B |
| 1 | **Newest-release fix.** `install.sh`: the shared block and `newest_version` from the release list. Shared signing action: `latest` input; `converters.yml` sets it to false. `development.md`: untick "latest" for converter releases. New `scripts/install-test.sh` in `ci.yml` | tests pass. Merged to `main` on its own (pull request to `develop`, then `main`) |
| 2 | **First converter release** (by the user). Hand trial of `converters.yml` (dry run), then the tag `nmap-to-cbom-v1.0.0`, then publish the draft with "latest" unticked | `/releases/latest` still shows `v0.0.3`; `install.sh` in a container still installs `v0.0.3` |
| 3 | **`--setup`, report only:** `--setup` / `--yes` parsing; the 3.2 checks; the 3.3 recommendations; the 3.4 output, colours and exit codes; the normal scan's missing-tool messages point to `--setup`; the shared block copied in | `scan-test.sh` passes |
| 4 | **`--setup` installs or updates `nmap-to-cbom`;** the question through `/dev/tty` | it installs, updates an older one, and leaves a newer one alone (in containers) |
| 5 | **Ship it:** `build-release.sh` packs `scripts/scan.sh` as `pqchunter-scan` (not in the Windows archive); `install.sh` installs it when the archive has it, so older releases still install. A note on 0004 decision 6 | a local `build-release.sh` archive holds it; `install.sh` still installs `v0.0.3`, which has no `pqchunter-scan` |
| 6 | **Docs:** `network-scan.md` section 1 starts with `pqchunter-scan --setup`; its nmap table is fixed to match 3.3; the steps by hand stay for Windows and others. `install.md`: what is installed, the next step for network scans. The `scan.sh` header | the guides match the script |
| 7 | **Container check:** a new `scripts/setup-check.sh` (Docker, like `distro-check.sh`) | every row of 5 passes |
| 8 | **Review:** simplify, code review, the before-commit checks | no open findings |
| 9 | Pull request into `develop` (the user) | CI passes |

## 5. Tests

- **CI, `scripts/install-test.sh` (new):**
  - the shared blocks are identical;
  - `newest_version` on saved lists:
    - one-line and many-line JSON;
    - a converter release on top;
    - an `-rc` tag;
    - a later fix to an older line;
    - no match;
  - `version_lt` cases;
  - `sha256_check` with a good and a changed file.
- **CI, `scripts/scan-test.sh` (extended).** It sets `PQCHUNTER_REPO` to a repository that doesn't exist, so the newest versions are always "unknown" and the result is the same with or without a network. Cases:
  - no nmap in `PATH`: the yellow warning, the recommended command, exit 2;
  - a stub nmap without the scripts: the scripts warning;
  - a stub nmap with them: `ok`;
  - `NMAP_TO_CBOM` set: left alone;
  - `--setup` usage errors;
  - the colour rules: none in a pipe or with `NO_COLOR=1`; yellow around the nmap warning in a pseudo terminal (`script`);
  - all current tests unchanged.
- **CI:** shellcheck, already run on `scripts/*.sh`.
- **Container check (`scripts/setup-check.sh`, local, after step 2):**
  - Ubuntu 24.04, Alpine 3.21 (BusyBox tools) and Rocky 9: `--setup --yes` installs `nmap-to-cbom`, then `--setup` shows it `ok`, with the nmap warning while nmap is absent;
  - no terminal and no `--yes`: nothing installed;
  - a terminal and the answer `n`: nothing installed;
  - a stub `nmap-to-cbom` that reports 0.9.0: it is updated;
  - on Ubuntu, nmap installed by hand, then one real scan of a local test container (sshd and `openssl s_server` with a throwaway test key, never committed). It must give the same verdicts as the host's nmap.
- **By hand (the user):** macOS; after the next PQCHunter release, `install.sh` installs `pqchunter-scan`.
- **AGENTS.md before-commit checks:** run as always. No Rust code changes, so the binary sizes don't change.

## 6. Safety rules

- **It installs only `nmap-to-cbom`,** and only from this repository's releases, after the checksum (and signature) check.
- **No `sudo`, no package manager, no system changes;** nmap commands are printed only.
- **Nothing installs without consent:** never without a yes, `--yes` or a terminal; never during a normal scan.
- **No secrets anywhere:** the scripts and reports hold no secrets; the test key exists only inside the throwaway container.

## 7. What does not change

- `pqchunter-cli` and `nmap-to-cbom`: no Rust changes, the same sizes.
- The scan itself: the nmap command and its flags (still tested equal to the guide's).
- `install.sh`'s options and default behaviour, apart from how it finds the newest release.

## 8. Open points for the user

- **A.** Ship `scan.sh` in the PQCHunter archives as `pqchunter-scan`, installed by `install.sh` next to `pqchunter-cli` (Linux and macOS only). Recommended: otherwise only people with the source tree can run `--setup`. This changes 0004 decision 6 ("not in the release archives").
- **B.** The command name `pqchunter-scan`. `scan.sh` alone is too common a name to put on `PATH`.
