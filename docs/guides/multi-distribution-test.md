# Testing on many Linux distributions

`scripts/distro-check.sh` runs PQCHunter inside 18 Linux distributions, each in its own Docker container, and checks that it finds and rates what is installed there.

## What it does

For each distribution, in a fresh container:

1. Installs OpenSSL, OpenSSH, nginx, PostgreSQL, Postfix and Apache with their default settings.
2. Makes SSH host keys of several types and sizes.
3. Runs four scans: the host keys, the whole system, the repository's test files, and the live OpenSSL check.
4. Checks that every host key's type and size match what `ssh-keygen` says in the same container.

The containers are removed when they finish. Nothing on your machine is scanned.

## What you need

- Linux with Docker, on x86_64.
- Internet access (the containers download packages).
- About 5 GB of disk for the images.

## Run it

**1. Build PQCHunter for old Linux systems.** The binary must run on every image, so build it against an old glibc. The release script does this in Rocky Linux 8 (it needs a clean working tree):

```sh
scripts/build-release.sh x86_64-unknown-linux-gnu v$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1) dist
tar -xzf dist/pqchunter-v*-x86_64-unknown-linux-gnu.tar.gz -C dist
```

For the static build, use `x86_64-unknown-linux-musl` instead. It runs everywhere but has no live OpenSSL check.

**2. Run the check** (about 10 minutes, all 18 at once):

```sh
scripts/distro-check.sh dist/pqchunter-cli results
```

To test only some distributions, name them at the end:

```sh
scripts/distro-check.sh dist/pqchunter-cli results ubuntu:24.04 debian:12-slim
```

## Read the results

**On screen:** one line per host key. `host key ok` is good. `HOST KEY MISMATCH` means PQCHunter read a key wrongly; the script then exits with 1.

**In `results/<distribution>/`:**

| File | What it holds |
|---|---|
| `run.log` | The system name, what was installed, and the exit code of each scan |
| `system.txt`, `system.json` | The whole-system scan: text report and CBOM |
| `fixtures.txt`, `fixtures.json` | The scan of the test files: should give the same verdicts on every distribution |
| `live.txt`, `live.json` | The live OpenSSL check |
| `hostkeys.txt`, `hostkeys.json` | The host-key scan |
| `keygen.txt`, `postconf.txt` | What `ssh-keygen` and Postfix themselves report, to compare with |

**What to look for:**

- The exit codes in `run.log` should be the same on every distribution: `system` and `fixtures` give 1 (a FAIL was found), `hostkeys` gives 4. With the gnu build, `live` gives 1; with the musl build it gives 0 (the check cannot run).
- If a package is missing from the `installed:` line, its findings are missing too. That is the distribution's mirror, not a PQCHunter fault.
- To compare two runs, keep the old `results` folder and compare the verdicts in the `.json` files. Certificates named after the container (`CN=<random>`) differ on every run.

## Clean up

The containers write their results as root, so remove the folder with:

```sh
sudo rm -rf results
```
