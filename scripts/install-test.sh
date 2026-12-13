#!/bin/sh
# Tests the part that install.sh and scan.sh share, without a network.
#   1. Every script that has the shared part has the same copy of it.
#   2. The release lookup, the version compare and the checksum check work.
# Usage: scripts/install-test.sh
# Exit: 0 all passed, 1 a check failed.
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
failed=0

fail() {
    echo "FAIL $*" >&2
    failed=1
}

# --- 1. The copies are the same ---
shared_of() { sed -n '/^# --- Shared by install.sh and scan.sh/,/^# --- End of the shared part/p' "$root/scripts/$1"; }
copies=0
for f in install.sh scan.sh; do
    shared_of "$f" > "$tmp/$f.shared"
    [ -s "$tmp/$f.shared" ] || continue
    copies=$((copies + 1))
    cmp -s "$tmp/install.sh.shared" "$tmp/$f.shared" || fail "the shared part of $f differs from install.sh"
done
[ -s "$tmp/install.sh.shared" ] || fail "install.sh has no shared part"

# --- 2. The functions ---
# The shared functions call these three.
# shellcheck disable=SC2317
die() { echo "die: $*" >&2; return 1; }
# shellcheck disable=SC2317
warn() { :; }
# shellcheck disable=SC2317
log() { :; }
# shellcheck source=/dev/null
. "$tmp/install.sh.shared"

# expect NAME WANTED ACTUAL
expect() {
    [ "$2" = "$3" ] || fail "$1: wanted [$2], got [$3]"
}

# release_tags reads the list through fetch; a saved list stands in for GitHub.
# shellcheck disable=SC2317
fetch() { cat "$tmp/list.json"; }

# A tag that starts with "pre-" is made a prerelease: "pre-v1.0.0" gives tag v1.0.0.
list_many_lines() {
    for t in "$@"; do
        pre=false
        case $t in pre-*) pre=true t=${t#pre-} ;; esac
        printf '  {\n    "url": "x",\n    "tag_name": "%s",\n    "draft": false,\n    "assets": [ { "name": "a" } ],\n    "prerelease": %s\n  },\n' "$t" "$pre"
    done
}
list_one_line() {
    printf '['
    for t in "$@"; do printf '{"tag_name":"%s","assets":[],"prerelease":false},' "$t"; done
    printf '{"tag_name":"v0.0.0","prerelease":false}]'
}
newest() { release_tags | newest_tag "$1"; }

list_many_lines v0.0.3 v0.0.2 v0.0.1 > "$tmp/list.json"
expect "many lines" v0.0.3 "$(newest '')"
list_one_line v0.0.3 v0.0.2 > "$tmp/list.json"
expect "one line" v0.0.3 "$(newest '')"

list_many_lines nmap-to-cbom-v1.0.0 v0.0.3 v0.0.2 > "$tmp/list.json"
expect "a converter release on top is not picked for pqchunter" v0.0.3 "$(newest '')"
expect "the converter is found by its prefix" nmap-to-cbom-v1.0.0 "$(newest nmap-to-cbom-)"

list_many_lines v0.1.0-rc1 v0.0.9 v0.0.10 v0.0.2 > "$tmp/list.json"
expect "a release candidate is skipped and 10 is above 9" v0.0.10 "$(newest '')"

list_many_lines pre-v9.0.0 v0.0.4 v1.0.1 v1.0.0 v0.9.9 > "$tmp/list.json"
expect "a prerelease is skipped; the highest wins, not the newest made" v1.0.1 "$(newest '')"

# prerelease before tag_name in each release
printf '[{"prerelease":false,"tag_name":"v2.0.0"},{"prerelease":true,"tag_name":"v3.0.0"},{"prerelease":false,"tag_name":"v1.0.0"}]' > "$tmp/list.json"
expect "the field order does not matter" v2.0.0 "$(newest '')"

list_many_lines nmap-to-cbom-v1.0.0 > "$tmp/list.json"
expect "no match gives nothing" "" "$(newest '')"
: > "$tmp/list.json"
expect "an empty list gives nothing" "" "$(newest '')"

# version_lt
lt() { version_lt "$2" "$3" && got=yes || got=no; expect "version_lt $2 $3" "$1" "$got"; }
lt yes 2.27 2.28
lt no 2.28 2.28
lt no 2.35 2.28
lt no 0.9.0 0.0.10
lt yes 0.0.9 0.0.10
lt no 1.0.0 0.9.9

# sha256_check: a good file and a changed one
(
    cd "$tmp" || exit 1
    echo data > file.tar.gz
    sha256sum file.tar.gz > file.tar.gz.sha256
    sha256_check file.tar.gz.sha256 > /dev/null 2>&1 || echo "FAIL a good checksum is refused" >&2
    echo changed > file.tar.gz
    ! sha256_check file.tar.gz.sha256 > /dev/null 2>&1 || echo "FAIL a changed file passes the checksum" >&2
) 2> "$tmp/sha.err"
if [ -s "$tmp/sha.err" ]; then
    cat "$tmp/sha.err" >&2
    failed=1
fi

[ "$failed" -eq 0 ] && echo "install-test: all passed"
exit "$failed"
