#!/bin/sh
# Install the pqchunter release binary and its rule packs.
#
#   curl -fsSL https://raw.githubusercontent.com/monsoondream/PQCHunter/main/scripts/install.sh | sh
#
# It picks the build for this machine:
#   Linux with glibc 2.28 or newer   *-unknown-linux-gnu   (full, with the live OpenSSL check)
#   Linux with older glibc, or musl  *-unknown-linux-musl  (static; no live OpenSSL check)
#   VMware ESXi                      x86_64-unknown-linux-musl
#   macOS on Apple Silicon           aarch64-apple-darwin  (also from a Rosetta shell)
#
# Options (environment variables):
#   PQCHUNTER_VERSION=v0.0.1     install this release tag (default: latest)
#   PQCHUNTER_TARGET=<target>    use this build instead of the detected one
#                                (e.g. x86_64-unknown-linux-musl)
#   PQCHUNTER_REQUIRE_COSIGN=1   refuse to install unless cosign checks the signature
#   PQCHUNTER_PREFIX=/opt/bin    install the binary here (default: /usr/local/bin as root, else ~/.local/bin)
#   PQCHUNTER_DATA=/opt/pqc      install rule packs here (default: /usr/local/share/pqchunter as root,
#                                else ~/.local/share/pqchunter)
#   PQCHUNTER_REPO=owner/repo    GitHub repository to download from
#
# The SHA-256 checksum is always checked. When cosign is installed, the signature is checked
# too. Details: docs/guides/install.md
set -eu

BIN="pqchunter-cli"
SCAN="pqchunter-scan"
# The gnu builds are made on glibc 2.28 (Rocky Linux 8); older glibc cannot run them.
GLIBC_MIN="2.28"

log() { printf '%s\n' "$*"; }
warn() { printf 'pqchunter install: warning: %s\n' "$*" >&2; }
die() { printf 'pqchunter install: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required"; }
is_root() { [ "$(id -u)" = "0" ]; }

# --- Shared by install.sh and scan.sh. scripts/install-test.sh fails when the copies differ. ---
REPO="${PQCHUNTER_REPO:-monsoondream/PQCHunter}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

# True when version $1 is lower than $2 (both like 2.28).
version_lt() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, x, "."); nb = split(b, y, ".");
        for (i = 1; i <= (na > nb ? na : nb); i++) {
            if (x[i] + 0 < y[i] + 0) exit 0;
            if (x[i] + 0 > y[i] + 0) exit 1;
        }
        exit 1
    }'
}

# Gives up on a try only when the download stalls (under 1 KB/s for a minute), so a slow
# link still gets the whole file. The file "-" is the standard output.
fetch() {
    curl -fsSL --connect-timeout 30 --speed-limit 1024 --speed-time 60 --retry 3 --retry-delay 2 -o "$1" "$2"
}

# The names of the releases of this repository that are not marked as prereleases. Drafts
# are not in the list. Tags are never used: a tag can exist before its release does. A
# release's "tag_name" and "prerelease" are read as a pair, whichever comes first.
release_tags() {
    fetch - "https://api.github.com/repos/${REPO}/releases?per_page=30" |
        grep -oE '"(tag_name|prerelease)": *("[^"]*"|true|false)' |
        awk -F'"' '
            /"tag_name"/ { tag = $4 }
            /"prerelease"/ { pre = ($0 ~ /false/) ? "false" : "true" }
            tag != "" && pre != "" { if (pre == "false") print tag; tag = ""; pre = "" }'
}

# Reads tag names and prints the highest PREFIXvX.Y.Z, or nothing. A tag with anything
# else after the three numbers (-rc1) is skipped, and so is a tag with another prefix, so
# the releases of the other program in this repository are never picked.
newest_tag() {
    awk -v p="$1" '
        index($0, p "v") != 1 { next }
        { v = substr($0, length(p) + 2) }
        v !~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { next }
        { split(v, n, ".") }
        !found || n[1] + 0 > a || (n[1] + 0 == a && (n[2] + 0 > b || (n[2] + 0 == b && n[3] + 0 > c))) {
            found = 1; a = n[1] + 0; b = n[2] + 0; c = n[3] + 0; best = $0
        }
        END { if (found) print best }'
}

sha256_check() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$1"
    else
        command -v shasum >/dev/null 2>&1 || die "'shasum' is required"
        shasum -a 256 -c "$1"
    fi
}

# signature_check ARCHIVE BASE_URL WORKFLOW TAG_PREFIX
# cosign is used when it is installed. A release without a signature is refused then, so a
# mirror that drops the signature cannot quietly turn the check off. The signature must come
# from WORKFLOW (a file of this repository) running for a tag that starts with TAG_PREFIX.
signature_check() {
    archive="$1" base="$2" workflow="$3" tag_prefix="$4"
    if ! command -v cosign >/dev/null 2>&1; then
        [ "${PQCHUNTER_REQUIRE_COSIGN:-}" != "1" ] || die "PQCHUNTER_REQUIRE_COSIGN=1 but cosign is not installed (https://docs.sigstore.dev/)"
        warn "cosign is not installed: only the SHA-256 checksum was checked"
        return
    fi
    fetch "${archive}.sigstore.json" "${base}/${archive}.sigstore.json" ||
        die "cosign is installed but this release has no signature (${archive}.sigstore.json)"
    # GitHub names ignore case, so the match does too; characters such as '.' in the name are
    # matched as themselves.
    repo_re=$(printf '%s' "$REPO" | sed 's/[][\.*^$+?(){}|]/\\&/g')
    if ! out=$(cosign verify-blob \
        --bundle "${archive}.sigstore.json" \
        --certificate-identity-regexp "(?i)^https://github\.com/${repo_re}/\.github/workflows/${workflow%.yml}\.yml@refs/tags/${tag_prefix}v.*$" \
        --certificate-oidc-issuer "$OIDC_ISSUER" \
        "$archive" 2>&1); then
        printf '%s\n' "$out" >&2
        die "cosign signature check failed for ${archive}"
    fi
    log "Signature checked with cosign."
}
# --- End of the shared part. ---

# The glibc version (e.g. 2.35), or nothing on musl and other C libraries. getconf answers
# only on glibc; ldd is trusted only when it names glibc (musl's ldd says "musl libc").
glibc_version() {
    v=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $NF}')
    [ -n "$v" ] || v=$(ldd --version 2>&1 | awk 'NR == 1 && /GLIBC|GNU libc/ {print $NF}')
    case "$v" in [0-9]*.[0-9]*) printf '%s\n' "$v" ;; esac
}

linux_target() {
    cpu="$1"
    glibc="$(glibc_version)"
    if [ -z "$glibc" ]; then
        log "No glibc found (musl or another C library): using the static build, which has no live OpenSSL check." >&2
        echo "${cpu}-unknown-linux-musl"
    elif version_lt "$glibc" "$GLIBC_MIN"; then
        log "glibc $glibc is older than $GLIBC_MIN: using the static build, which has no live OpenSSL check." >&2
        echo "${cpu}-unknown-linux-musl"
    else
        echo "${cpu}-unknown-linux-gnu"
    fi
}

detect_target() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64 | Linux/amd64) linux_target x86_64 ;;
        Linux/aarch64 | Linux/arm64) linux_target aarch64 ;;
        # ESXi runs Linux programs but has no glibc of its own to rely on: the static build.
        VMkernel/x86_64) echo "x86_64-unknown-linux-musl" ;;
        Darwin/arm64) echo "aarch64-apple-darwin" ;;
        # An x86_64 shell on a Mac is either Rosetta on Apple Silicon (runs the arm64 build)
        # or an Intel Mac, which has no prebuilt binary.
        Darwin/x86_64)
            [ "$(sysctl -in sysctl.proc_translated 2>/dev/null)" = "1" ] ||
                die "Intel Macs have no prebuilt binary; build from source (docs/guides/install.md)"
            echo "aarch64-apple-darwin" ;;
        *) die "no prebuilt binary for $(uname -s)/$(uname -m); build from source or download by hand (docs/guides/install.md)" ;;
    esac
}

# The builds this script can install (Windows is downloaded by hand).
check_target() {
    case "$1" in
        x86_64-unknown-linux-gnu | x86_64-unknown-linux-musl | aarch64-unknown-linux-gnu | \
            aarch64-unknown-linux-musl | aarch64-apple-darwin) ;;
        *) die "'$1' is not a build this script installs; see docs/guides/install.md for the list (Windows: download by hand)" ;;
    esac
}

default_prefix() { if is_root; then echo "/usr/local/bin"; else echo "${HOME}/.local/bin"; fi; }
default_data() { if is_root; then echo "/usr/local/share/pqchunter"; else echo "${XDG_DATA_HOME:-${HOME}/.local/share}/pqchunter"; fi; }

main() {
    need curl
    need tar
    target="${PQCHUNTER_TARGET:-$(detect_target)}"
    check_target "$target"
    version="${PQCHUNTER_VERSION:-$(release_tags | newest_tag "")}"
    [ -n "$version" ] || die "could not find the latest release of ${REPO}"

    archive="pqchunter-${version}-${target}.tar.gz"
    base="https://github.com/${REPO}/releases/download/${version}"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT INT TERM
    cd "$tmp"

    log "Downloading $archive"
    fetch "$archive" "${base}/${archive}" || die "download failed: ${base}/${archive}"
    fetch "${archive}.sha256" "${base}/${archive}.sha256" || die "download failed: ${archive}.sha256"
    sha256_check "${archive}.sha256" >/dev/null || die "checksum mismatch for ${archive}"
    signature_check "$archive" "$base" release.yml ""

    tar -xzf "$archive"
    if [ ! -f "$BIN" ] || [ ! -d rules/vendors ]; then
        die "${archive} does not hold ${BIN} and rules/; nothing was installed"
    fi
    prefix="${PQCHUNTER_PREFIX:-$(default_prefix)}"
    data="${PQCHUNTER_DATA:-$(default_data)}"
    mkdir -p "$prefix" "$data"
    # Both are copied next to their place first and then moved in, so a failed copy leaves the
    # old install as it was. The rules folder is replaced as a whole: a rule pack that a newer
    # release removed must not stay behind and keep being loaded.
    cp "$BIN" "${prefix}/.${BIN}.new"
    chmod 0755 "${prefix}/.${BIN}.new"
    # The scan helper is in the archives of releases after 0.0.3 (not in the Windows ones).
    if [ -f "$SCAN" ]; then
        cp "$SCAN" "${prefix}/.${SCAN}.new"
        chmod 0755 "${prefix}/.${SCAN}.new"
    fi
    rm -rf "${data}/.rules.new" "${data}/.rules.old"
    cp -R rules "${data}/.rules.new"
    mv -f "${prefix}/.${BIN}.new" "${prefix}/${BIN}"
    if [ -f "$SCAN" ]; then mv -f "${prefix}/.${SCAN}.new" "${prefix}/${SCAN}"; fi
    [ ! -d "${data}/rules" ] || mv "${data}/rules" "${data}/.rules.old"
    mv "${data}/.rules.new" "${data}/rules"
    rm -rf "${data}/.rules.old"

    log "Installed ${BIN} ${version} (${target}) to ${prefix}/${BIN}"
    if [ -f "$SCAN" ]; then log "Installed ${SCAN} to ${prefix}/${SCAN} (network scans: ${SCAN} --setup)"; fi
    log "Rule packs: ${data}/rules"
    case ":${PATH}:" in *":${prefix}:"*) ;; *) log "Add ${prefix} to your PATH." ;; esac
    log "Next: ${BIN} --output host.cdx.json all"
    log "(The rule packs are built in; ${data}/rules is a copy to read or change, used with --rules-dir.)"
}

main "$@"
