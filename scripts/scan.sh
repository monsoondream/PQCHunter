#!/bin/sh
# Scans hosts or networks with nmap, turns the result into a CBOM, and rates it with PQCHunter.
# It runs the three commands of docs/guides/network-scan.md, one after the other.
# Only scan networks you are allowed to scan.
#
# Usage: scan.sh [-6] [-p PORTS] [-d DIR] TARGET...
#        scan.sh --setup [--yes]
#   TARGET   an IP address, a CIDR range, a host name or a domain (nmap's target form)
#   -6       scan over IPv6
#   -p PORTS scan these TCP ports instead of nmap's 1000 most common: numbers and ranges
#            like 22,443,8000-8100, or - for all 65535 (slow)
#   -d DIR   where the three files go (default: the current folder); made if missing
#   --setup  checks that a scan can run: pqchunter-cli, nmap-to-cbom and nmap, each found on
#            PATH. It installs or updates nmap-to-cbom after asking (--yes does not ask). It
#            never installs pqchunter-cli or nmap: it says how, and flags what is missing.
# Files:  DIR/scan.xml (nmap), DIR/scan.cbom.json (what was seen), DIR/rated.cdx.json (rated)
# Exit:   the exit code of pqchunter-cli (0 PASS, 1 FAIL, 3 INTERIM, 4 NOT RATED);
#         2 for wrong usage, a missing program, or a failed scan or conversion.
#         With --setup: 0 when a scan can run, 2 when something is still missing.
# While nmap runs, a terminal shows one line with the elapsed time; a pipe or file shows nothing.
# The programs are found on PATH; NMAP_TO_CBOM and PQCHUNTER can name them instead.
name=${0##*/}
usage() {
    echo "usage: $name [-6] [-p PORTS] [-d DIR] TARGET...   (only scan networks you are allowed to scan)" >&2
    echo "       $name --setup [--yes]" >&2
    exit 2
}
log() { printf '%s\n' "$*"; }
warn() { printf '%s: warning: %s\n' "$name" "$*" >&2; }
die() {
    printf '%s: %s\n' "$name" "$1" >&2
    exit 2
}
# need PROGRAM: stops when the program cannot be run.
need() {
    command -v "$1" > /dev/null 2>&1 || die "$1 was not found; run: $name --setup"
}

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

# ---- --setup ----

CLI_MIN=0.0.3
CONVERTER_PREFIX=nmap-to-cbom-
# Where each system gets its prebuilt converter: the static builds run on any Linux.
CONVERTER_TARGETS='Linux/x86_64 x86_64-unknown-linux-musl
Linux/amd64 x86_64-unknown-linux-musl
Linux/aarch64 aarch64-unknown-linux-musl
Linux/arm64 aarch64-unknown-linux-musl
VMkernel/x86_64 x86_64-unknown-linux-musl
Darwin/arm64 aarch64-apple-darwin'
# The nmap command for each package manager, first match wins. %S is "sudo " for a user and
# nothing for root. Printed only, never run. Each was run in a fresh container: apt needs
# update first, Alpine needs nmap-scripts, and pacman needs -Syu (-Sy alone is a partial upgrade).
NMAP_HINTS='apt-get|%S apt-get update && %S apt-get install nmap
dnf|%S dnf install nmap
yum|%S yum install nmap
zypper|%S zypper install nmap
apk|%S apk add nmap nmap-scripts
pacman|%S pacman -Syu nmap
brew|brew install nmap'

# Colour as pqchunter-cli does: on a terminal, not with NO_COLOR, not with TERM=dumb.
colour=
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then colour=1; fi
# paint CODE TEXT: plain colours, not bold, so a warning is never taken for a verdict.
paint() {
    if [ -n "$colour" ]; then printf '\033[%sm%s\033[0m' "$1" "$2"; else printf '%s' "$2"; fi
}
status() { paint "$1" "$2"; printf '\n'; }
good() { status 32 "${1:-ok}"; }
flag() { status 33 "warning: $1"; }
problem() { status 31 "error: $1"; }
hint() { printf '      %s\n' "$1"; }

# bare TAG: the version of a tag (v0.0.3 and nmap-to-cbom-v1.0.0 give 0.0.3 and 1.0.0).
bare() { printf '%s' "${1##*v}"; }
# row NAME VERSION NEWEST_TAG: the start of a report line.
row() { printf '  %-14s %-9s %-14s ' "$1" "${2:-none}" "${3:+newest $(bare "$3")}"; }
# version_of PROGRAM FIELD: the version word of the program's first --version line.
version_of() {
    command -v "$1" > /dev/null 2>&1 || return 0
    "$1" --version 2> /dev/null | awk -v f="$2" 'NR == 1 { print $f; exit }'
}
is_root() { [ "$(id -u)" = 0 ]; }

# ask QUESTION: yes with --yes, else asks on the terminal. No terminal means no.
ask() {
    [ "$yes" = 1 ] && return 0
    if ! (exec < /dev/tty) 2> /dev/null; then
        log "(no terminal: nothing was installed; run $name --setup --yes to install)"
        return 1
    fi
    printf '%s [y/N] ' "$1"
    read -r answer < /dev/tty || return 1
    case $answer in y | Y | yes | Yes | YES) return 0 ;; *) return 1 ;; esac
}

install_hint_cli() {
    hint "Install or update it: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh | sh"
}

check_cli() {
    cli_ver=$(version_of "$rate" 2)
    row pqchunter-cli "$cli_ver" "$cli_new"
    if [ -z "$cli_ver" ]; then
        flag "not in PATH"
    elif version_lt "$cli_ver" "$CLI_MIN"; then
        flag "too old: a network scan needs $CLI_MIN or newer"
    elif [ -n "$cli_new" ] && version_lt "$cli_ver" "$(bare "$cli_new")"; then
        flag "a newer release is available"
        install_hint_cli
        return
    else
        good
        return
    fi
    install_hint_cli
    needs=$((needs + 1))
}

# The folder for nmap-to-cbom: where it is now, else beside pqchunter-cli when that folder can
# be written, else the usual one.
converter_dir() {
    found=$(command -v "$convert" 2> /dev/null)
    if [ -n "$found" ]; then
        dirname "$found"
        return
    fi
    found=$(command -v "$rate" 2> /dev/null)
    if [ -n "$found" ] && [ -w "$(dirname "$found")" ]; then
        dirname "$found"
    elif is_root; then
        echo /usr/local/bin
    else
        echo "${HOME}/.local/bin"
    fi
}

converter_target() {
    key="$(uname -s)/$(uname -m)"
    # An x86_64 shell on a Mac can be Rosetta on Apple Silicon, which runs the arm64 build.
    if [ "$key" = Darwin/x86_64 ] && [ "$(sysctl -in sysctl.proc_translated 2> /dev/null)" = 1 ]; then
        key=Darwin/arm64
    fi
    printf '%s\n' "$CONVERTER_TARGETS" | awk -v k="$key" '$1 == k { print $2; found = 1 } END { exit !found }'
}

# download_converter TAG TARGET DIR: the archive, its checksum and signature checked, and the
# program unpacked into DIR. A failure ends only this subshell (die), with its own message.
download_converter() {
    tag=$1 target=$2 work=$3
    archive="${tag}-${target}.tar.gz"
    base="https://github.com/${REPO}/releases/download/${tag}"
    (
        cd "$work" || exit 1
        fetch "$archive" "${base}/${archive}" || die "download failed: ${base}/${archive}"
        fetch "${archive}.sha256" "${base}/${archive}.sha256" || die "download failed: ${archive}.sha256"
        sha256_check "${archive}.sha256" > /dev/null || die "checksum mismatch for ${archive}"
        signature_check "$archive" "$base" converters.yml "$CONVERTER_PREFIX"
        tar -xzf "$archive" nmap-to-cbom || die "${archive} does not hold nmap-to-cbom"
    )
}

# install_converter TAG DIR: puts nmap-to-cbom into DIR. The new file is copied next to the
# old one and then moved in, so a failed copy leaves the old one as it was.
install_converter() {
    tag=$1 dest=$2
    if ! target=$(converter_target); then
        problem "no prebuilt nmap-to-cbom for $(uname -s)/$(uname -m); build it from converters/nmap"
        return 1
    fi
    work=$(mktemp -d) || return 1
    # The archive's file must be a plain file: a link would be followed by cp.
    if download_converter "$tag" "$target" "$work" \
        && [ -f "$work/nmap-to-cbom" ] && [ ! -L "$work/nmap-to-cbom" ] \
        && mkdir -p "$dest" \
        && cp "$work/nmap-to-cbom" "$dest/.nmap-to-cbom.new" \
        && chmod 0755 "$dest/.nmap-to-cbom.new" \
        && mv -f "$dest/.nmap-to-cbom.new" "$dest/nmap-to-cbom"; then
        rm -rf "$work"
        log "Installed nmap-to-cbom $(bare "$tag") to $dest/nmap-to-cbom"
        return 0
    fi
    rm -rf "$work" "$dest/.nmap-to-cbom.new"
    problem "nmap-to-cbom was not installed"
    return 1
}

# offer_converter TAG: asks, installs, and checks that the program can now be found.
# Returns 0 only when it was installed and is on PATH.
offer_converter() {
    dest=$(converter_dir)
    if [ -d "$dest" ] && [ ! -w "$dest" ]; then
        problem "$dest is not writable; run $name --setup as a user who can write there"
        return 1
    fi
    ask "Install nmap-to-cbom $(bare "$1") to $dest?" || return 1
    install_converter "$1" "$dest" || return 1
    command -v "$convert" > /dev/null 2>&1 && return 0
    flag "$dest is not in PATH; add it, or name the program with NMAP_TO_CBOM"
    return 1
}

# converter_state: named, current, offline, old or missing.
converter_state() {
    if [ -n "${NMAP_TO_CBOM:-}" ]; then
        echo named
    elif [ -n "$conv_ver" ] && { [ -z "$conv_new" ] || ! version_lt "$conv_ver" "$(bare "$conv_new")"; }; then
        echo current
    elif [ -z "$conv_new" ]; then
        echo offline
    elif [ -n "$conv_ver" ]; then
        echo old
    else
        echo missing
    fi
}

check_converter() {
    conv_ver=$(version_of "$convert" 2)
    row nmap-to-cbom "$conv_ver" "$conv_new"
    case $(converter_state) in
        current) good ;;
        old)
            flag "older than the newest release"
            offer_converter "$conv_new" || true
            ;;
        missing)
            flag "not installed"
            offer_converter "$conv_new" || needs=$((needs + 1))
            ;;
        offline)
            flag "not installed, and no release was found (no network, or none made yet)"
            [ -n "$conv_ver" ] || needs=$((needs + 1))
            ;;
        named)
            # The user named the program: it is checked, never replaced.
            if [ -n "$conv_ver" ]; then good "ok (named by NMAP_TO_CBOM, left alone)"; else
                flag "NMAP_TO_CBOM is set, but that program was not found"
                needs=$((needs + 1))
            fi
            ;;
    esac
}

# nmap_command: the install command of this system's package manager, or nothing.
nmap_command() {
    cmd=$(printf '%s\n' "$NMAP_HINTS" | while IFS='|' read -r pm text; do
        if command -v "$pm" > /dev/null 2>&1; then
            printf '%s\n' "$text"
            break
        fi
    done)
    if is_root; then sudo=''; else sudo='sudo '; fi
    printf '%s' "$cmd" | sed "s/%S /$sudo/g"
}

check_nmap() {
    row nmap "$(version_of nmap 3)"
    if ! command -v nmap > /dev/null 2>&1; then
        flag "nmap is not in PATH"
        cmd=$(nmap_command)
        if [ -n "$cmd" ]; then hint "Install it:  $cmd"; else
            hint "Install it with your system's package manager, or from https://nmap.org/download.html"
        fi
        hint "If nmap is installed in another folder, add that folder to PATH."
        needs=$((needs + 1))
        return
    fi
    # Each of the three names counted once, even if nmap lists a name twice.
    found=$(nmap --script-help "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert" 2> /dev/null |
        awk '/^(ssh2-enum-algos|ssl-enum-ciphers|ssl-cert)$/ && !seen[$0]++ { n++ } END { print n + 0 }')
    if [ "${found:-0}" -ne 3 ]; then
        flag "nmap is missing scripts a scan needs (${found:-0} of 3 found)"
        hint "Install your system's nmap scripts package (Alpine: apk add nmap-scripts)."
        needs=$((needs + 1))
        return
    fi
    good
}

setup() {
    yes=0
    if [ $# -gt 0 ]; then
        if [ "$1" != --yes ] || [ $# -ne 1 ]; then usage; fi
        yes=1
    fi
    command -v curl > /dev/null 2>&1 || die "curl is required for --setup"
    tags=$(release_tags)
    cli_new=$(printf '%s\n' "$tags" | newest_tag "")
    conv_new=$(printf '%s\n' "$tags" | newest_tag "$CONVERTER_PREFIX")
    needs=0
    log "What a network scan needs:"
    if [ -z "$tags" ]; then flag "the release list could not be read from GitHub; newest versions are not checked"; fi
    check_cli
    check_converter
    check_nmap
    if [ "$needs" -eq 0 ]; then
        log "Ready: a scan can run."
        exit 0
    fi
    log "Not ready yet: see the warnings above."
    exit 2
}

convert=${NMAP_TO_CBOM:-nmap-to-cbom}
rate=${PQCHUNTER:-pqchunter-cli}
if [ "${1:-}" = --setup ]; then
    shift
    setup "$@"
fi

# valid_ports PORTS: 1 to 65535, in numbers and upward ranges separated by commas, or - for all.
# Nothing else is accepted, so the value can go to nmap as it is. The value is read by awk as
# input, never as a program variable, so a backslash in it is never turned into another character.
valid_ports() {
    case $1 in -) return 0 ;; '' | *[!0-9,-]*) return 1 ;; esac
    printf '%s\n' "$1" | awk -F, '
        function port(x) { return x ~ /^[0-9]+$/ && x + 0 >= 1 && x + 0 <= 65535 }
        function item(x,    r, m) {
            m = split(x, r, "-")
            if (m == 1) return port(r[1])
            return m == 2 && port(r[1]) && port(r[2]) && r[1] + 0 <= r[2] + 0
        }
        { for (i = 1; i <= NF; i++) if (!item($i)) exit 1 }'
}

six='' dir=. ports='' port_option=''
while getopts 6d:p: opt; do
    case $opt in
        6) six=-6 ;;
        d) dir=$OPTARG ;;
        p) ports=$OPTARG port_option=1 ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage
if [ -n "$port_option" ]; then
    valid_ports "$ports" || die "not a port list: '$ports' (use numbers and ranges from 1 to 65535, like 22,443,8000-8100, or - for all)"
    [ "$ports" != - ] || ports=1-65535
fi
# A target is given to nmap as it is, so it must look like a target: letters, digits and
# . : / , _ - only, and never start with -, which nmap would read as an option.
for target in "$@"; do
    case $target in
        '' | -* | *[!A-Za-z0-9.:/,_-]*) die "not a host or network: $target" ;;
    esac
done

need nmap
need "$convert"
need "$rate"
mkdir -p "$dir" || die "cannot make the folder $dir"

# On a terminal, one line shows that nmap is still running and for how long. It is rewritten
# in place every second and erased when nmap ends, so nothing of it stays on the screen. It is
# drawn on file 3, a copy of the terminal, so it reaches the screen while nmap's stderr goes to
# a file (also from the Ctrl-C trap, which runs while that redirection is still in place). nmap's own messages (an unresolved name, a warning) are passed on above the line as
# soon as they come, so they never share its line. The helper stops by itself when this script
# is gone.
show_elapsed() {
    shown=0
    trap 'rm -f "$errs"; exit 0' HUP
    trap 'pass_messages; exit 0' TERM
    start=$(date +%s)
    while { sleep 1 & wait $!; } && kill -0 $$ 2> /dev/null; do
        pass_messages
        t=$(($(date +%s 2> /dev/null) - start))
        [ "$t" -ge 0 ] || t=0
        if [ "$t" -lt 60 ]; then span="${t}s"; else span="$((t / 60))m $((t % 60))s"; fi
        printf '\r\033[K%s: nmap is scanning, %s elapsed' "$name" "$span" >&3
    done
    # The script was ended by a signal that is not trapped: its message file stays no longer.
    rm -f "$errs"
}
# pass_messages: what nmap wrote since the last call, above the status line. The count is
# moved on before writing, so a stop request in the middle never writes a message twice.
pass_messages() {
    size=$(wc -c < "$errs" 2> /dev/null) || return 0
    size=$((size + 0))
    [ "$size" -gt "$shown" ] || return 0
    from=$((shown + 1)) count=$((size - shown)) shown=$size
    printf '\r\033[K' >&3
    tail -c +"$from" "$errs" | head -c "$count" >&3
}
ticker=
errs=
# hide_elapsed: stops the helper (it passes on nmap's last messages), erases the line and
# removes the message file.
hide_elapsed() {
    [ -n "$ticker" ] || return 0
    kill "$ticker" 2> /dev/null
    wait "$ticker" 2> /dev/null
    printf '\r\033[K' >&3
    rm -f "$errs"
    ticker='' errs=''
    trap - INT
}

printf '%s: scanning %s%s (only scan networks you are allowed to scan)\n' "$name" "$*" "${ports:+ on ports $ports}" >&2
if [ -t 2 ] && [ "${TERM:-}" != dumb ] && errs=$(mktemp 2> /dev/null); then
    exec 3>&2
    show_elapsed &
    ticker=$!
    # Ctrl-C: nmap's messages so far are shown, the line is erased, then the script ends by the
    # same signal, so a caller still sees an interrupt. A kill of this script is not trapped (a
    # trap would wait for nmap to end); the helper then stops by itself within a second.
    trap 'hide_elapsed; kill -INT $$' INT
fi
run_nmap() {
    # The nmap command of the guide. $six is empty or -6, so it is left unquoted on purpose.
    # shellcheck disable=SC2086
    nmap $six ${ports:+-p"$ports"} -sV -n --resolve-all --script ssh2-enum-algos,ssl-enum-ciphers,ssl-cert -oX "$dir/scan.xml" "$@" > /dev/null
}
if [ -n "$errs" ]; then run_nmap "$@" 2> "$errs"; else run_nmap "$@"; fi || { hide_elapsed; die "nmap failed; nothing was rated"; }
hide_elapsed
"$convert" -o "$dir/scan.cbom.json" "$dir/scan.xml" || die "the scan could not be converted; nothing was rated"
"$rate" --target "network $*" --output "$dir/rated.cdx.json" all --path "$dir/scan.cbom.json"
