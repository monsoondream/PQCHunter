#!/bin/sh
# Tests scripts/scan.sh without scanning anything: a stub named nmap stands in for the real one.
# Usage: scripts/scan-test.sh <nmap-to-cbom binary> <pqchunter-cli binary>
# Exit: 0 all passed, 1 a check failed, 2 bad arguments.
if [ $# -ne 2 ] || [ ! -x "$1" ] || [ ! -x "$2" ]; then
    echo "usage: scan-test.sh <nmap-to-cbom> <pqchunter-cli>" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
NMAP_TO_CBOM=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
PQCHUNTER=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
export NMAP_TO_CBOM PQCHUNTER
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/empty"
sample="$root/converters/nmap/tests/data/ubuntu-scan-nmap7.94.xml"
failed=0

# The stub writes its arguments to $tmp/args, copies the sample to the file after -oX, and
# exits with $STUB_EXIT.
cat > "$tmp/bin/nmap" <<STUB
#!/bin/sh
printf '%s\n' "\$*" > "$tmp/args"
while [ \$# -gt 0 ]; do
    [ "\$1" = -oX ] && cp "$sample" "\$2"
    shift
done
exit "\${STUB_EXIT:-0}"
STUB
chmod +x "$tmp/bin/nmap"

# check NAME WANTED_EXIT [scan.sh arguments]: runs scan.sh with the stub first on PATH.
check() {
    name=$1 want=$2
    shift 2
    rm -f "$tmp/args"
    PATH="$tmp/bin:$PATH" "$root/scripts/scan.sh" "$@" > "$tmp/out" 2> "$tmp/err"
    got=$?
    [ "$got" -eq "$want" ] && return 0
    echo "FAIL $name: exit $got, wanted $want" >&2
    sed 's/^/    /' "$tmp/err" >&2
    failed=1
}
# expect NAME CONDITION...: the condition is a test command.
expect() {
    name=$1
    shift
    "$@" && return 0
    echo "FAIL $name" >&2
    failed=1
}
# Used through expect.
# shellcheck disable=SC2317
not_run() { [ ! -e "$tmp/args" ]; }

check "no target is a usage error" 2
expect "nmap is not run without a target" not_run
check "a target that looks like an option is refused" 2 -d "$tmp/o1" -- -oN/tmp/x
expect "nmap is not run for an option-like target" not_run
check "a target with a shell character is refused" 2 -d "$tmp/o1" '192.0.2.1;id'
expect "nmap is not run for a bad target" not_run
check "an unknown option is a usage error" 2 -x 192.0.2.1

# The sample holds FAIL rows, so pqchunter-cli exits 1, and scan.sh must pass that on.
check "a scan is converted and rated" 1 -d "$tmp/o2" 192.0.2.0/24 www.example.test
expect "the nmap XML is kept" [ -s "$tmp/o2/scan.xml" ]
expect "the CBOM is kept" [ -s "$tmp/o2/scan.cbom.json" ]
expect "the rated report is kept" [ -s "$tmp/o2/rated.cdx.json" ]
expect "the report is shown" grep -q "Result: FAIL" "$tmp/err"
# The flags are the ones of the guide's command, so the two cannot drift apart.
guide=$(grep -m1 '^nmap -sV .* -oX scan.xml 192.0.2.0/24 www.example.test$' "$root/docs/guides/network-scan.md" | sed 's/^nmap //; s/"//g; s| -oX scan.xml | -oX '"$tmp/o2/scan.xml"' |')
expect "nmap gets the guide's command" [ "$(cat "$tmp/args")" = "$guide" ]

check "-6 scans over IPv6" 1 -6 -d "$tmp/o3" 2001:db8::1
expect "nmap gets -6 first" grep -q '^-6 -sV ' "$tmp/args"

STUB_EXIT=1 check "a failed nmap run is exit 2" 2 -d "$tmp/o4" 192.0.2.1
expect "nothing is rated after a failed scan" [ ! -e "$tmp/o4/rated.cdx.json" ]

rm -f "$tmp/args"
PATH="$tmp/empty" "$root/scripts/scan.sh" -d "$tmp/o5" 192.0.2.1 > /dev/null 2> "$tmp/err"
expect "a missing nmap is exit 2" [ $? -eq 2 ]
expect "a missing nmap is named" grep -q "nmap" "$tmp/err"

[ "$failed" -eq 0 ] && echo "scan-test: all passed"
exit "$failed"
