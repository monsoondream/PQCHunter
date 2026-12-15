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

# The stub writes its arguments to $tmp/args, waits $STUB_SLEEP seconds, copies the sample to
# the file after -oX, and exits with $STUB_EXIT. It says $STUB_WARN on stderr when that is set.
cat > "$tmp/bin/nmap" <<STUB
#!/bin/sh
case "\$1" in
    --version) echo "Nmap version 7.94SVN ( https://nmap.org )"; exit 0 ;;
    --script-help) [ "\${STUB_SCRIPTS:-3}" = 3 ] && printf 'ssh2-enum-algos\nssl-enum-ciphers\nssl-cert\n'; exit 0 ;;
esac
printf '%s\n' "\$*" > "$tmp/args"
[ -z "\${STUB_WARN:-}" ] || echo "\$STUB_WARN" >&2
sleep "\${STUB_SLEEP:-0}"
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
# A file (not a terminal) gets no status line: no carriage return, no escape, no "elapsed".
# Used through expect.
# shellcheck disable=SC2317
no_status() { ! grep -q elapsed "$tmp/err" && ! grep -q "$(printf '\033')" "$tmp/err" && ! grep -q "$(printf '\r')" "$tmp/err"; }
expect "a file gets no status line" no_status
expect "the first message is the scanning line" grep -q "^scan.sh: scanning 192.0.2.0/24 www.example.test (only scan" "$tmp/err"
expect "the nmap XML is kept" [ -s "$tmp/o2/scan.xml" ]
expect "the CBOM is kept" [ -s "$tmp/o2/scan.cbom.json" ]
expect "the rated report is kept" [ -s "$tmp/o2/rated.cdx.json" ]
expect "the report is shown" grep -q "Result: FAIL" "$tmp/err"
# The flags are the ones of the guide's command, so the two cannot drift apart.
guide=$(grep -m1 '^nmap -sV .* -oX scan.xml 192.0.2.0/24 www.example.test$' "$root/docs/guides/network-scan.md" | sed 's/^nmap //; s/"//g; s| -oX scan.xml | -oX '"$tmp/o2/scan.xml"' |')
expect "nmap gets the guide's command" [ "$(cat "$tmp/args")" = "$guide" ]
STUB_WARN=stub-warning check "an nmap message reaches a file as before" 1 -d "$tmp/o2b" 192.0.2.1
expect "the nmap message is in the file" grep -qx "stub-warning" "$tmp/err"

check "-6 scans over IPv6" 1 -6 -d "$tmp/o3" 2001:db8::1
expect "nmap gets -6 first" grep -q '^-6 -sV ' "$tmp/args"

# -p PORTS: passed to nmap as one -p argument; anything that is not a port list is refused
# before nmap runs.
check "-p passes the ports" 1 -p 22,443,8000-8100 -d "$tmp/o3p" 192.0.2.1
expect "nmap gets -p with the ports" grep -q '^-p22,443,8000-8100 -sV ' "$tmp/args"
expect "the ports are named" grep -q "scanning 192.0.2.1 on ports 22,443,8000-8100 (only scan" "$tmp/err"
check "-p - means every port" 1 -p - -d "$tmp/o3p" 192.0.2.1
expect "nmap gets 1-65535" grep -q '^-p1-65535 -sV ' "$tmp/args"
check "-6 and -p together" 1 -6 -p 443 -d "$tmp/o3p" 2001:db8::1
expect "nmap gets -6 then -p" grep -q '^-6 -p443 -sV ' "$tmp/args"
# The $(id) value is meant literally: it must be refused, never run.
# shellcheck disable=SC2016,SC1003
for bad in '' 0 65536 '22,,443' ',22' '22,' '80-22' '22-' '-22' '1-2-3' 'T:22' 'U:53' ' 22' '22 443' '22;id' '$(id)' '22-443,a' '1e3' '\0612' '22\' '2\,3' 'x\cy'; do
    rm -f "$tmp/args"
    check "-p '$bad' is refused" 2 -p "$bad" -d "$tmp/o3q" 192.0.2.1
    expect "nmap is not run for -p '$bad'" not_run
done
expect "a bad port list is named" grep -q "not a port list" "$tmp/err"

STUB_EXIT=1 check "a failed nmap run is exit 2" 2 -d "$tmp/o4" 192.0.2.1
expect "nothing is rated after a failed scan" [ ! -e "$tmp/o4/rated.cdx.json" ]

rm -f "$tmp/args"
PATH="$tmp/empty" "$root/scripts/scan.sh" -d "$tmp/o5" 192.0.2.1 > /dev/null 2> "$tmp/err"
expect "a missing nmap is exit 2" [ $? -eq 2 ]
expect "a missing nmap is named" grep -q "nmap" "$tmp/err"

# --- The status line while nmap runs. It needs a terminal, so script(1) gives the scan one.
# The stub nmap takes 2 seconds. Only with the script(1) of util-linux (-e and -c). ---
if script -qec true /dev/null > /dev/null 2>&1; then
    # tty_scan NAME WANTED_EXIT ENVIRONMENT: a scan on a terminal; the screen text is in $tmp/tty.
    tty_scan() {
        name=$1 want=$2
        script -qec "PATH='$tmp/bin:$PATH' $3 '$root/scripts/scan.sh' -d '$tmp/o6' 192.0.2.1" /dev/null > "$tmp/tty" 2>&1
        got=$?
        [ "$got" -eq "$want" ] && return 0
        echo "FAIL $name: exit $got, wanted $want" >&2
        failed=1
    }
    # Used through expect.
    # shellcheck disable=SC2317
    on_screen() { grep -q "$1" "$tmp/tty"; }
    # shellcheck disable=SC2317
    # The last status text on the screen is followed by the erase sequence. (Each tick also
    # starts with it, so only what comes after the last "elapsed" counts.)
    # shellcheck disable=SC2317
    erased() { grep elapsed "$tmp/tty" | tail -n 1 | sed 's/.*elapsed//' | grep -q "$(printf '\r\033')\\[K"; }
    # shellcheck disable=SC2317
    helper_gone() { ! command -v pgrep > /dev/null 2>&1 || ! pgrep -f "$tmp/o6" > /dev/null; }

    tty_scan "a scan on a terminal" 1 "STUB_SLEEP=2"
    expect "the elapsed time is shown" on_screen "nmap is scanning, [12]s elapsed"
    expect "the line is erased after nmap" erased
    expect "the report still follows" on_screen "exit code 1"
    expect "no helper is left running" helper_gone
    # nmap's own message must not share a line with the status text.
    tty_scan "a scan on a terminal with an nmap message" 1 "STUB_SLEEP=2 STUB_WARN=stub-warning"
    expect "the nmap message is shown" on_screen "stub-warning"
    expect "the nmap message is not on the status line" [ -z "$(grep -c 'elapsedstub-warning' "$tmp/tty" | grep -v '^0$')" ]
    expect "the status line is erased at the end" erased
    # Ctrl-C after 2.5 seconds: nmap's message is still shown, the line is erased, and the script
    # ends by the interrupt (script(1) passes the ^C keystroke to the terminal it made).
    (sleep 2.5; printf '\003') | script -qec "PATH='$tmp/bin:$PATH' STUB_SLEEP=8 STUB_WARN=stub-warning '$root/scripts/scan.sh' -d '$tmp/o6' 192.0.2.1" /dev/null > "$tmp/tty" 2>&1
    expect "Ctrl-C ends the scan by the interrupt" [ $? -eq 130 ]
    expect "Ctrl-C keeps nmap's message" on_screen "stub-warning"
    expect "Ctrl-C erases the line" erased
    expect "Ctrl-C leaves no helper" helper_gone
    tty_scan "TERM=dumb on a terminal" 1 "TERM=dumb STUB_SLEEP=2"
    expect "no status line with TERM=dumb" [ -z "$(grep -c 'nmap is scanning' "$tmp/tty" | grep -v '^0$')" ]
    tty_scan "a scan that fails at once" 2 "STUB_EXIT=1"
    expect "no status line before the first second" [ -z "$(grep -c 'nmap is scanning' "$tmp/tty" | grep -v '^0$')" ]
    expect "the failure is said as before" on_screen "nmap failed; nothing was rated"
fi

# --- --setup. Nothing is installed or downloaded: curl is a stub that always fails, so the
# newest versions are unknown, and PATH holds only the tools the script needs (a real nmap on
# this machine must not be found). ---
tools_path="$tmp/tools"
mkdir "$tmp/tools"
for tool in awk grep sed uname id dirname mktemp cat sh; do
    ln -s "$(command -v "$tool")" "$tmp/tools/$tool"
done
printf '#!/bin/sh\nexit 22\n' > "$tmp/tools/curl"
chmod +x "$tmp/tools/curl"

# setup_run NAME WANTED_EXIT PATH [SHELL CODE]: --setup with that PATH, after running the code
# (it sets or unsets environment variables).
setup_run() {
    name=$1 want=$2 path=$3
    (
        eval "${4:-:}"
        PATH="$path" exec "$root/scripts/scan.sh" --setup
    ) > "$tmp/out" 2> "$tmp/err"
    got=$?
    [ "$got" -eq "$want" ] && return 0
    echo "FAIL $name: exit $got, wanted $want" >&2
    sed 's/^/    /' "$tmp/out" "$tmp/err" >&2
    failed=1
}
# Used through expect.
# shellcheck disable=SC2317
in_out() { grep -q -- "$1" "$tmp/out"; }
# No ESC in the output. Used through expect.
# shellcheck disable=SC2317
plain() { ! grep -q "$(printf '\033')" "$tmp/out"; }

setup_run "--setup with no nmap" 2 "$tools_path"
expect "the missing nmap is a warning" in_out "warning: nmap is not in PATH"
expect "an install hint is shown" in_out "Install it"
expect "PATH is mentioned" in_out "add that folder to PATH"
expect "the other tools are ok" in_out "pqchunter-cli  .*ok"
expect "the unreadable release list is said" in_out "release list could not be read"
expect "a pipe gets no colour" plain

# With apt-get present, the command for it is shown (sudo only for a user who is not root).
mkdir "$tmp/pm"
printf '#!/bin/sh\nexit 0\n' > "$tmp/pm/apt-get"
chmod +x "$tmp/pm/apt-get"
setup_run "--setup with apt-get and no nmap" 2 "$tmp/pm:$tools_path"
if [ "$(id -u)" = 0 ]; then want_cmd="apt-get update && apt-get install nmap"; else want_cmd="sudo apt-get update && sudo apt-get install nmap"; fi
expect "the apt-get command is shown" in_out "Install it:  $want_cmd\$"

setup_run "--setup with nmap and its scripts" 0 "$tmp/bin:$tools_path"
expect "all ok is Ready" in_out "Ready: a scan can run."
expect "the nmap version is shown" in_out "7.94SVN"

setup_run "--setup with nmap but no scripts" 2 "$tmp/bin:$tools_path" "STUB_SCRIPTS=0; export STUB_SCRIPTS"
expect "the missing scripts are named" in_out "missing scripts a scan needs (0 of 3 found)"

setup_run "--setup with no nmap-to-cbom" 2 "$tmp/bin:$tools_path" "unset NMAP_TO_CBOM"
expect "a missing converter is said" in_out "nmap-to-cbom .*warning: not installed"
expect "nothing is installed without a release" in_out "no release was found"

setup_run "--setup with a named converter that is not there" 2 "$tmp/bin:$tools_path" "NMAP_TO_CBOM=/nonexistent/nmap-to-cbom"
expect "the bad name is said" in_out "NMAP_TO_CBOM is set, but that program was not found"

setup_run "--setup --yes" 0 "$tmp/bin:$tools_path"
"$root/scripts/scan.sh" --setup bogus > /dev/null 2>&1
expect "an unknown --setup option is exit 2" [ $? -eq 2 ]
"$root/scripts/scan.sh" --setup --yes extra > /dev/null 2>&1
expect "an extra --setup argument is exit 2" [ $? -eq 2 ]

# Colour: yellow around the nmap warning on a terminal, none with NO_COLOR. Needs script(1).
if script -qec true /dev/null > /dev/null 2>&1; then
    script -qec "PATH='$tools_path' $root/scripts/scan.sh --setup" /dev/null > "$tmp/out" 2>&1
    expect "the nmap warning is yellow on a terminal" grep -q "$(printf '\033')\[33mwarning: nmap is not in PATH" "$tmp/out"
    expect "ok is green on a terminal" grep -q "$(printf '\033')\[32mok" "$tmp/out"
    script -qec "PATH='$tools_path' NO_COLOR=1 $root/scripts/scan.sh --setup" /dev/null > "$tmp/out" 2>&1
    expect "NO_COLOR gives no colour" plain
fi

[ "$failed" -eq 0 ] && echo "scan-test: all passed"
exit "$failed"
