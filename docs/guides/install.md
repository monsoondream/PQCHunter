# Install and verify PQCHunter

## 1. Install script (Linux, macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/monsoondream/PQCHunter/main/scripts/install.sh | sh
```

The script:
1. Picks the build for your machine:

   | Machine | Build |
   |---|---|
   | Linux x86_64 or ARM64 with glibc 2.28 or newer (RHEL/Rocky 8+, Debian 10+, Ubuntu 20.04+, Arch, Kali, ...) | `*-unknown-linux-gnu`: everything, including the live OpenSSL check |
   | Linux with an older glibc, or without glibc (Alpine, BusyBox, VMware ESXi) | `*-unknown-linux-musl`: static, runs anywhere, but has no live OpenSSL check (a static program cannot load the system's OpenSSL library) |
   | macOS on Apple Silicon (also from a Rosetta shell) | `aarch64-apple-darwin` (no live OpenSSL check: it looks only for Linux's library names) |

2. Downloads the archive and its `.sha256` file, and **always** checks the SHA-256 checksum.
3. Checks the cosign signature when cosign is installed (section 3). If cosign is installed and the release has no signature, it stops.
4. Installs `pqchunter-cli`, and `pqchunter-scan` (the helper for network scans) when the release has it. As root they go to `/usr/local/bin`; otherwise to `~/.local/bin`. The script installs only PQCHunter: for a [network scan](network-scan.md), run `pqchunter-scan --setup` afterwards; it checks `nmap` and `nmap-to-cbom`, and installs `nmap-to-cbom` after asking.
5. Installs the rule packs. As root they go to `/usr/local/share/pqchunter/rules`; otherwise to `~/.local/share/pqchunter/rules`. The folder is replaced as a whole, so a pack that a newer release removed does not stay behind.

Options (environment variables):

| Variable | Meaning | Default |
|---|---|---|
| `PQCHUNTER_VERSION` | Release tag to install, e.g. `v0.0.1` | the newest release with a plain `vX.Y.Z` tag (other releases in the repository, such as the converter's, are ignored) |
| `PQCHUNTER_TARGET` | Build to install instead of the detected one, e.g. `x86_64-unknown-linux-musl` | detected |
| `PQCHUNTER_REQUIRE_COSIGN` | Set to `1` to refuse to install unless cosign checks the signature | off |
| `PQCHUNTER_PREFIX` | Folder for the binary | `/usr/local/bin` (root) or `~/.local/bin` |
| `PQCHUNTER_DATA` | Folder for rule packs | `/usr/local/share/pqchunter` (root) or `~/.local/share/pqchunter` |
| `PQCHUNTER_REPO` | GitHub repository (`owner/name`), for a fork | `monsoondream/PQCHunter` |

Prefer to read a script before you run it? Download it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/monsoondream/PQCHunter/main/scripts/install.sh
less install.sh
sh install.sh
```

## 2. Manual download (any OS, including Windows)

1. From the [Releases page](https://github.com/monsoondream/PQCHunter/releases), download `pqchunter-<version>-<target>.tar.gz` and the matching `.sha256` file.

   | Target | OS |
   |---|---|
   | `x86_64-unknown-linux-gnu` | Linux x86_64 with glibc 2.28+ (full, with the live OpenSSL check) |
   | `aarch64-unknown-linux-gnu` | Linux ARM64 with glibc 2.28+ (full, with the live OpenSSL check) |
   | `x86_64-unknown-linux-musl` | Linux x86_64, static: any Linux, also Alpine and VMware ESXi (no live OpenSSL check) |
   | `aarch64-unknown-linux-musl` | Linux ARM64, static (no live OpenSSL check) |
   | `aarch64-apple-darwin` | macOS Apple Silicon (no live OpenSSL check) |
   | `x86_64-pc-windows-msvc` | Windows x64 |

2. Check the checksum:
   - Linux: `sha256sum -c pqchunter-<version>-<target>.tar.gz.sha256`
   - macOS: `shasum -a 256 -c pqchunter-<version>-<target>.tar.gz.sha256`
   - Windows (PowerShell): run `Get-FileHash pqchunter-<version>-x86_64-pc-windows-msvc.tar.gz -Algorithm SHA256` and compare the hash with the `.sha256` file.
3. Unpack with `tar -xzf pqchunter-<version>-<target>.tar.gz`. `tar` is built into Windows 10 and later.

The archive holds `pqchunter-cli` (`pqchunter-cli.exe` on Windows), `pqchunter-scan` (Linux and macOS archives of releases after 0.0.3), a copy of the rule packs in `rules/` (the same packs are also built into the program), `LICENSE`, `NOTICE` and `README.md`.

**gnu or static?** Use the gnu build where it runs. The static build cannot ask the system's OpenSSL library anything, so besides having no live check, OpenSSL lists that only the library can expand (for example a cipher string like `kEECDH:kRSA`) are NOT RATED instead of rated. Everything else is the same: on 18 test systems, every other finding and verdict matched between the two builds.

Intel Macs, FreeBSD, QNX and other systems have no prebuilt binary yet. Build from source (section 5) or install from crates.io (section 4).

**Network scans** also need nmap and the `nmap-to-cbom` converter, which is released on its own (with its own checksum and signature): see the [network scan guide](network-scan.md#1-install).

## 3. Verify the signature with cosign (recommended)

Each release archive is signed in the release pipeline with keyless [Sigstore cosign](https://docs.sigstore.dev/). It has no long-lived signing key: the signature is tied to the GitHub release workflow and logged publicly. Install cosign, then run:

```sh
cosign verify-blob \
  --bundle pqchunter-<version>-<target>.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/monsoondream/PQCHunter/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  pqchunter-<version>-<target>.tar.gz
```

`Verified OK` means the archive was built by the official release workflow and has not been changed since.

You can also check the build provenance (SLSA) with the GitHub CLI:

```sh
gh attestation verify pqchunter-<version>-<target>.tar.gz --repo monsoondream/PQCHunter \
  --signer-workflow monsoondream/PQCHunter/.github/workflows/release.yml \
  --source-ref refs/tags/<version>
```

Offline or air-gapped sites: download and verify the release on a connected machine, then copy it to the site.

## 4. From crates.io (needs Rust and a C compiler)

```sh
cargo install pqchunter-cli --locked
```

This builds the full program from source (Rust 1.89 or newer, and a C compiler such as `gcc` or `clang`, which one of the libraries needs) and puts `pqchunter-cli` in `~/.cargo/bin`. The rule packs are built in. There is no signature check here: crates.io checks only that the download matches what was published. For a checked, prebuilt binary use sections 1 to 3.

## 5. Build from source

To build, you need Rust 1.89 or newer (`rustup default stable`).

```sh
cargo build -p pqchunter-cli --release                                                       # full: everything
cargo build -p pqchunter-cli --release --no-default-features --features slim                 # slim: binaries, certs, configs, rule packs
cargo build -p pqchunter-cli --profile release-micro --no-default-features --features micro  # micro: binary scanner only, smallest
```

The binary is in `target/release/` (or `target/release-micro/`).

To build a release archive exactly as the release workflow does. It builds only committed files (commit or stash changes first). Linux builds run in a container from a pinned image, so Docker is needed, and on a machine with the target's CPU:

```sh
scripts/build-release.sh x86_64-unknown-linux-gnu v0.0.1 dist    # glibc 2.28 build, made on Rocky Linux 8
scripts/build-release.sh x86_64-unknown-linux-musl v0.0.1 dist   # static build, made on Alpine
```

