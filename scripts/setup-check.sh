#!/bin/bash
# Checks `scan.sh --setup` in containers (Ubuntu, Alpine, Rocky), the way a user meets it:
#   - nmap is installed with the command --setup shows, then --setup says "Ready";
#   - nmap-to-cbom is installed, updated when older, left alone when newer;
#   - no terminal and no --yes installs nothing; on a terminal "n" installs nothing, "y" does;
#   - on Ubuntu, a real scan of a local TLS server gives a CBOM;
#   - a scan on a terminal shows the elapsed-time line while nmap runs and erases it, and a scan
#     that is not on a terminal shows no such line (Ubuntu, Debian, Alpine, Rocky);
#   - -p takes a good port list and refuses a bad one with each image's awk.
# GitHub is stood in for by a curl stub that serves a release of the converter built here, so
# nothing is downloaded from GitHub and nothing is published. The package managers do use the
# network. The test key of the TLS server is made inside the container and thrown away with it.
# Usage: scripts/setup-check.sh        (needs docker, cargo with the x86_64 musl target, script(1))
# Exit: 0 all passed, 1 a check failed, 2 cannot run.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
[ "$(uname -m)" = x86_64 ] || { echo "setup-check: x86_64 only" >&2; exit 2; }
for tool in docker cargo script; do
    command -v "$tool" > /dev/null || { echo "setup-check: $tool is needed" >&2; exit 2; }
done
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
target=x86_64-unknown-linux-musl
tag=nmap-to-cbom-v1.0.0

cargo build --release --locked --target "$target" --manifest-path "$root/converters/nmap/Cargo.toml" 2>&1 | tail -1
mkdir -p "$work/stubs" "$work/dl/$tag" "$work/stage"
cp "$root/converters/nmap/target/$target/release/nmap-to-cbom" "$work/stage/"
archive="$tag-$target.tar.gz"
tar -C "$work/stage" -czf "$work/dl/$tag/$archive" nmap-to-cbom
(cd "$work/dl/$tag" && sha256sum "$archive" > "$archive.sha256")
printf '[\n  {"tag_name": "%s", "prerelease": false},\n  {"tag_name": "v0.0.3", "prerelease": false}\n]\n' "$tag" > "$work/api.json"
printf '#!/bin/sh\necho "PQCHunter 0.0.3 - stand-in"\nexit 0\n' > "$work/stubs/pqchunter-cli"
cat > "$work/stubs/curl" <<'STUB'
#!/bin/sh
# Stands in for GitHub: the release list and the downloads come from /fake.
out=- url=
while [ $# -gt 0 ]; do
    case $1 in -o) out=$2; shift ;; http*) url=$1 ;; esac
    shift
done
case $url in
    */releases?per_page=*) src=/fake/api.json ;;
    */releases/download/*) src=/fake/dl/${url##*/releases/download/} ;;
    *) exit 22 ;;
esac
[ -f "$src" ] || exit 22
if [ "$out" = - ]; then cat "$src"; else cp "$src" "$out"; fi
STUB
chmod +x "$work/stubs/"*
# For the scan in the terminal checks: a stand-in nmap that takes 2 seconds, the real converter,
# and a stand-in pqchunter-cli.
mkdir -p "$work/scanstubs"
cp "$work/stage/nmap-to-cbom" "$work/stubs/pqchunter-cli" "$work/scanstubs/"
cat > "$work/scanstubs/nmap" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" > /tmp/nmap-args
sleep 2
while [ $# -gt 0 ]; do
    [ "$1" = -oX ] && cp /data/ubuntu-scan-nmap7.94.xml "$2"
    shift
done
STUB
chmod +x "$work/scanstubs/nmap"

# What runs inside each container (root). NMAP_INSTALL, HINT and REAL_SCAN come from outside.
cat > "$work/inner.sh" <<'INNER'
failed=0
cp /fake/stubs/* /usr/local/bin/
run() { sh /s/scan.sh "$@" > /tmp/out 2>&1; rc=$?; }
want() { [ "$2" = "$3" ] || { echo "FAIL $1: wanted [$2], got [$3]"; failed=1; }; }
has() { grep -q -- "$2" /tmp/out || { echo "FAIL $1: no [$2] in:"; sed 's/^/    /' /tmp/out; failed=1; }; }
conv() { /usr/local/bin/nmap-to-cbom --version 2>&1; }

run --setup --yes
want "first setup exits 2 (no nmap)" 2 "$rc"
has "the converter is installed" "Installed nmap-to-cbom 1.0.0 to /usr/local/bin/nmap-to-cbom"
has "nmap is a warning" "warning: nmap is not in PATH"
has "the install command is shown" "Install it:  $HINT"
want "the installed converter runs" "nmap-to-cbom 1.0.0" "$(conv)"

sh -c "$NMAP_INSTALL" > /tmp/install.log 2>&1 || { echo "FAIL the shown nmap command failed:"; tail -5 /tmp/install.log; failed=1; }
run --setup
want "ready after nmap is installed" 0 "$rc"
has "ready is said" "Ready: a scan can run."

printf '#!/bin/sh\necho "nmap-to-cbom 0.9.0"\n' > /usr/local/bin/nmap-to-cbom
run --setup --yes
want "an older converter is updated" 0 "$rc"
want "the update gives 1.0.0" "nmap-to-cbom 1.0.0" "$(conv)"

printf '#!/bin/sh\necho "nmap-to-cbom 2.0.0"\n' > /usr/local/bin/nmap-to-cbom
run --setup --yes
want "a newer converter is left alone" "nmap-to-cbom 2.0.0" "$(conv)"
! grep -q "Installed" /tmp/out || { echo "FAIL a newer converter was replaced"; failed=1; }

rm -f /usr/local/bin/nmap-to-cbom
run --setup < /dev/null
want "no terminal and no --yes exits 2" 2 "$rc"
has "no terminal is said" "no terminal"
[ ! -e /usr/local/bin/nmap-to-cbom ] || { echo "FAIL installed without a terminal"; failed=1; }

if [ -n "${REAL_SCAN:-}" ]; then
    run --setup --yes
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=localhost > /dev/null 2>&1
    openssl s_server -accept 443 -key /tmp/k.pem -cert /tmp/c.pem -www > /dev/null 2>&1 &
    sleep 1
    run -d /tmp/r 127.0.0.1
    [ -s /tmp/r/scan.xml ] && [ -s /tmp/r/scan.cbom.json ] || { echo "FAIL the scan made no files:"; sed 's/^/    /' /tmp/out; failed=1; }
    grep -q '"443"\|443' /tmp/r/scan.cbom.json 2> /dev/null || { echo "FAIL port 443 is not in the CBOM"; failed=1; }
fi
[ "$failed" -eq 0 ] && echo "container passed"
exit "$failed"
INNER

failed=0
# check_image IMAGE NMAP_INSTALL HINT [real scan]
check_image() {
    image=$1 install=$2 hint=$3 real=${4:-}
    echo "== $image"
    docker run --rm -i -v "$root/scripts:/s:ro" -v "$work:/fake:ro" \
        -e "NMAP_INSTALL=$install" -e "HINT=$hint" -e "REAL_SCAN=$real" "$image" sh -s < "$work/inner.sh" || failed=1
}
check_image ubuntu:24.04 'apt-get update && apt-get install -y nmap openssl' \
    'apt-get update && apt-get install nmap' real
check_image alpine:3.21 'apk add nmap nmap-scripts' 'apk add nmap nmap-scripts'
check_image rockylinux/rockylinux:9 'dnf install -y nmap' 'dnf install nmap'

# On a terminal: the answer n installs nothing, the answer y installs. script(1) gives the
# container a terminal and sends it the answer.
echo "== terminal answers (ubuntu:24.04)"
for answer in n y; do
    printf '%s\n' "$answer" | script -qec "docker run --rm -it -v '$root/scripts:/s:ro' -v '$work:/fake:ro' ubuntu:24.04 sh -c 'cp /fake/stubs/* /usr/local/bin/; sh /s/scan.sh --setup; test -e /usr/local/bin/nmap-to-cbom && echo RESULT-installed || echo RESULT-not-installed'" /dev/null > "$work/tty.$answer" 2>&1
done
grep -q "RESULT-not-installed" "$work/tty.n" || { echo "FAIL the answer n installed something"; failed=1; }
grep -q "RESULT-installed" "$work/tty.y" || { echo "FAIL the answer y installed nothing"; sed 's/^/    /' "$work/tty.y"; failed=1; }

# The elapsed-time line: on a terminal it appears and is erased; in a file or a pipe there is none.
# scan_in IMAGE [-t]: runs a scan; with -t it is on a terminal that script(1) provides.
scan_in() {
    cmd="cp /fake/scanstubs/* /usr/local/bin/; sh /s/scan.sh -d /tmp/r 192.0.2.1 2>&1"
    run="docker run --rm ${2:-} -v '$root/scripts:/s:ro' -v '$work:/fake:ro' -v '$root/converters/nmap/tests/data:/data:ro' $1 sh -c '$cmd'"
    if [ -n "${2:-}" ]; then script -qec "$run" /dev/null; else sh -c "$run"; fi
}
for image in ubuntu:24.04 debian:12-slim alpine:3.21 rockylinux/rockylinux:9; do
    echo "== elapsed-time line ($image)"
    scan_in "$image" -t > "$work/line.tty" 2>&1
    rc=$?
    grep -q "nmap is scanning, [12]s elapsed" "$work/line.tty" || { echo "FAIL no elapsed-time line on a terminal"; failed=1; }
    grep -q "elapsed$(printf '\r\033')\[K" "$work/line.tty" || { echo "FAIL the line was not erased"; failed=1; }
    grep -q "wrote /tmp/r/scan.cbom.json" "$work/line.tty" || { echo "FAIL the scan did not finish"; failed=1; }
    [ "$rc" -eq 0 ] || { echo "FAIL exit $rc on a terminal"; failed=1; }
    scan_in "$image" > "$work/line.file" 2>&1
    ! grep -q "elapsed" "$work/line.file" || { echo "FAIL a status line in a file"; failed=1; }
    ! grep -q "$(printf '\r')" "$work/line.file" || { echo "FAIL a carriage return in a file"; failed=1; }
    grep -q "wrote /tmp/r/scan.cbom.json" "$work/line.file" || { echo "FAIL the scan did not finish in a file"; failed=1; }
    # -p with this image's awk: a good list is used, a bad one is refused before nmap runs.
    ports="cp /fake/scanstubs/* /usr/local/bin/; sh /s/scan.sh -p 22,443,8000-8100 -d /tmp/r 192.0.2.1 2>&1; echo rc=\$?; cat /tmp/nmap-args; sh /s/scan.sh -p 80-22 -d /tmp/r 192.0.2.1 2>&1; echo rc=\$?"
    docker run --rm -v "$root/scripts:/s:ro" -v "$work:/fake:ro" -v "$root/converters/nmap/tests/data:/data:ro" "$image" sh -c "$ports" > "$work/ports" 2>&1
    if ! grep -q "on ports 22,443,8000-8100" "$work/ports" || ! grep -q "^rc=0" "$work/ports" \
        || ! grep -q "^-p22,443,8000-8100 -sV " "$work/ports"; then
        echo "FAIL a good port list"
        failed=1
    fi
    if ! grep -q "not a port list: '80-22'" "$work/ports" || ! grep -q "^rc=2" "$work/ports"; then
        echo "FAIL a bad port list"
        failed=1
    fi
done

[ "$failed" -eq 0 ] && echo "setup-check: all passed"
exit "$failed"
