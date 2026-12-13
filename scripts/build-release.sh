#!/usr/bin/env bash
# Builds one release target and packs it, the same way on a laptop and in GitHub Actions.
#
# Usage: scripts/build-release.sh <target> <tag> [out-dir]
#   e.g. scripts/build-release.sh x86_64-unknown-linux-gnu v0.0.1 dist
#
# Output in out-dir (default: dist):
#   pqchunter-<tag>-<target>.tar.gz          pqchunter-cli (.exe on Windows), rules/, LICENSE, NOTICE, README.md,
#                                            and pqchunter-scan (scripts/scan.sh; not on Windows)
#   pqchunter-<tag>-<target>.tar.gz.sha256   checksum line that `sha256sum -c` accepts
#
# Builds use the committed files only: the script stops if the working tree has changes.
#
# Linux builds run in a container, so they need Docker (or Podman as `docker`) and must run
# on a machine of the same CPU type (no cross-compiling); the script stops otherwise:
#   *-linux-gnu   Rocky Linux 8, glibc 2.28: runs on every Linux with glibc 2.28 or newer,
#                 and can load the system's OpenSSL for the live check.
#   *-linux-musl  Alpine, static: runs on any Linux (also without glibc), but cannot load
#                 libraries, so it has no live OpenSSL check.
# macOS and Windows builds use the local Rust toolchain.
# Set RUST_VERSION to choose the toolchain (default below; CI uses the same).
set -euo pipefail

TARGET="${1:?usage: build-release.sh <target> <tag> [out-dir]}"
TAG="${2:?usage: build-release.sh <target> <tag> [out-dir]}"
OUT="${3:-dist}"
RUST_VERSION="${RUST_VERSION:-1.100.1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

die() { echo "build-release: $*" >&2; exit 1; }

# Build images, pinned by digest so the same tag always builds from the same image. Update
# them on purpose: docker buildx imagetools inspect <image> --format '{{json .Manifest.Digest}}'
ROCKY_IMAGE="rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6"
ALPINE_IMAGE="rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915"
# rustup-init for the Rocky Linux build, pinned by version and checksum (from
# https://static.rust-lang.org/rustup/archive/<version>/<cpu>-unknown-linux-gnu/rustup-init.sha256).
RUSTUP_VERSION="1.29.3"
rustup_sha256() {
    case "$1" in
        x86_64) echo "b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55" ;;
        aarch64) echo "9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282" ;;
        *) die "no rustup checksum for $1" ;;
    esac
}

# Temporary folders, removed however the script ends.
WORK="" STAGE=""
trap 'rm -rf "$WORK" "$STAGE"' EXIT
# "<hash>  <file>", the line `sha256sum -c` reads (macOS has shasum instead of sha256sum).
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }

# Every target is built from the same committed files, so the archives all hold the same code.
[ -z "$(git status --porcelain --untracked-files=normal)" ] ||
    die "the working tree has changes or new files; commit or stash them first (git status)"

# The tag must name the version in Cargo.toml, so the file name and the program agree.
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
[ "$TAG" = "v$version" ] || die "tag $TAG does not match the Cargo.toml version v$version"

# The CPU of this machine, in Rust's names.
host_cpu() {
    case "$(uname -m)" in
        x86_64 | amd64) echo x86_64 ;;
        aarch64 | arm64) echo aarch64 ;;
        *) uname -m ;;
    esac
}

# Linux: build inside a container from the committed files. The container runs for the
# target's CPU, which must be this machine's CPU: otherwise the archive would be named for
# one CPU and hold a program for another.
build_in_container() {
    local image="$1" setup="$2" cpu="${TARGET%%-*}" platform
    [ "$cpu" = "$(host_cpu)" ] || die "$TARGET must be built on a $cpu machine; this one is $(host_cpu)"
    case "$cpu" in x86_64) platform=linux/amd64 ;; aarch64) platform=linux/arm64 ;; *) die "unknown CPU $cpu" ;; esac
    WORK="$(mktemp -d)"
    git archive HEAD | tar -x -C "$WORK"
    # The build output is handed back to this user even when the build fails. The subshell's
    # status is read on the next line, not with ||, which would turn off its set -e: a failed
    # setup step must stop the build there, not show up later as a missing compiler.
    docker run --rm --platform "$platform" -v "$WORK:/src" -w /src "$image" sh -c "
        ( set -e; $setup
          cargo build --locked --release -p pqchunter-cli --target-dir /src/target )
        rc=\$?
        chown -R $(id -u):$(id -g) /src
        exit \$rc" || die "the $TARGET build failed"
    cp "$WORK/target/release/pqchunter-cli" "$OUT/.pqchunter-cli.$TARGET"
}

build() {
    case "$TARGET" in
        *-unknown-linux-gnu)
            local cpu="${TARGET%%-*}" sum
            sum="$(rustup_sha256 "$cpu")"
            build_in_container "$ROCKY_IMAGE" "
                # Package mirrors fail now and then: try three times, then stop with a clear message.
                for try in 1 2 3; do dnf install -y -q gcc >/dev/null && break; echo \"dnf failed (try \$try of 3)\" >&2; sleep 20; done
                command -v cc >/dev/null || { echo 'build-release: gcc could not be installed' >&2; exit 1; }
                curl -fsSL --retry 3 -o /tmp/rustup-init https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$cpu-unknown-linux-gnu/rustup-init
                echo '$sum  /tmp/rustup-init' | sha256sum -c - >/dev/null
                chmod +x /tmp/rustup-init
                /tmp/rustup-init -y -q --profile minimal --default-toolchain $RUST_VERSION
                . \"\$HOME/.cargo/env\""
            ;;
        *-unknown-linux-musl)
            # The image's own Rust is used, so RUST_VERSION must match the image tag.
            [ "$RUST_VERSION" = "1.100.1" ] || die "the musl build image has Rust 1.100.1; update ALPINE_IMAGE for $RUST_VERSION"
            build_in_container "$ALPINE_IMAGE" "apk add -q musl-dev >/dev/null" ;;
        *-apple-darwin | *-pc-windows-msvc)
            rustup target add "$TARGET" >/dev/null
            cargo build --locked --release -p pqchunter-cli --target "$TARGET"
            local exe=""
            [[ "$TARGET" == *windows* ]] && exe=".exe"
            cp "target/$TARGET/release/pqchunter-cli$exe" "$OUT/.pqchunter-cli.$TARGET" ;;
        *) die "unknown target $TARGET" ;;
    esac
}

# A real scan of the test files, when this machine can run the binary: the program must
# start, read the files and write a report (exit 0-4; 2 means the scan could not run).
smoke() {
    local bin="$1" report code=0
    report="$(mktemp)"
    "$bin" --output "$report" all tests/fixtures --rules-dir crates/pqchunter-rulepack/rules/vendors >/dev/null 2>&1 || code=$?
    if [ "$code" -eq 2 ] || [ "$code" -gt 4 ]; then die "smoke scan failed with exit code $code"; fi
    grep -q '"bomFormat": *"CycloneDX"' "$report" || die "smoke scan wrote no CycloneDX report"
    rm -f "$report"
    echo "smoke scan: ok (exit code $code)"
}

can_run() {
    case "$(uname -s)/$(uname -m)/$TARGET" in
        Linux/x86_64/x86_64-unknown-linux-*|Linux/aarch64/aarch64-unknown-linux-*) return 0 ;;
        Darwin/arm64/aarch64-apple-darwin) return 0 ;;
        MINGW*/x86_64/x86_64-pc-windows-msvc|MSYS*/x86_64/x86_64-pc-windows-msvc) return 0 ;;
    esac
    return 1
}

pack() {
    local name="pqchunter-$TAG-$TARGET" exe=""
    [[ "$TARGET" == *windows* ]] && exe=".exe"
    STAGE="$(mktemp -d)"
    mv "$OUT/.pqchunter-cli.$TARGET" "$STAGE/pqchunter-cli$exe"
    # The rule packs live in the rule-pack crate; the archive keeps them at the top as rules/.
    cp -R crates/pqchunter-rulepack/rules LICENSE NOTICE README.md "$STAGE/"
    local files=("pqchunter-cli$exe" rules LICENSE NOTICE README.md)
    # The scan helper is a shell script, so there is none for Windows.
    if [[ -z "$exe" ]]; then
        install -m 0755 scripts/scan.sh "$STAGE/pqchunter-scan"
        files+=(pqchunter-scan)
    fi
    if can_run; then smoke "$STAGE/pqchunter-cli$exe"; fi
    tar -C "$STAGE" -czf "$OUT/$name.tar.gz" "${files[@]}"
    (cd "$OUT" && sha256 "$name.tar.gz" > "$name.tar.gz.sha256")
    echo "packed: $OUT/$name.tar.gz"
}

build
pack
