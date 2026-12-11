#!/bin/sh
# Scans hosts or networks with nmap, turns the result into a CBOM, and rates it with PQCHunter.
# It runs the three commands of docs/guides/network-scan.md, one after the other.
# Only scan networks you are allowed to scan.
#
# Usage: scripts/scan.sh [-6] [-d DIR] TARGET...
#   TARGET  an IP address, a CIDR range, a host name or a domain (nmap's target form)
#   -6      scan over IPv6
#   -d DIR  where the three files go (default: the current folder); made if missing
# Files:  DIR/scan.xml (nmap), DIR/scan.cbom.json (what was seen), DIR/rated.cdx.json (rated)
# Exit:   the exit code of pqchunter-cli (0 PASS, 1 FAIL, 3 INTERIM, 4 NOT RATED);
#         2 for wrong usage, a missing program, or a failed scan or conversion.
# The programs are found on PATH; NMAP_TO_CBOM and PQCHUNTER can name them instead.
usage() {
    echo "usage: scan.sh [-6] [-d DIR] TARGET...   (only scan networks you are allowed to scan)" >&2
    exit 2
}
die() {
    echo "scan.sh: $1" >&2
    exit 2
}
# need PROGRAM: stops when the program cannot be run.
need() {
    command -v "$1" > /dev/null 2>&1 || die "$1 was not found; see docs/guides/network-scan.md, 1. Install"
}

six='' dir=.
while getopts 6d: opt; do
    case $opt in
        6) six=-6 ;;
        d) dir=$OPTARG ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage
# A target is given to nmap as it is, so it must look like a target: letters, digits and
# . : / , _ - only, and never start with -, which nmap would read as an option.
for target in "$@"; do
    case $target in
        '' | -* | *[!A-Za-z0-9.:/,_-]*) die "not a host or network: $target" ;;
    esac
done

convert=${NMAP_TO_CBOM:-nmap-to-cbom}
rate=${PQCHUNTER:-pqchunter-cli}
need nmap
need "$convert"
need "$rate"
mkdir -p "$dir" || die "cannot make the folder $dir"

echo "scan.sh: scanning $* (only scan networks you are allowed to scan)" >&2
# The nmap command of the guide. $six is empty or -6, so it is left unquoted on purpose.
# shellcheck disable=SC2086
nmap $six -sV -n --resolve-all --script ssh2-enum-algos,ssl-enum-ciphers,ssl-cert -oX "$dir/scan.xml" "$@" > /dev/null \
    || die "nmap failed; nothing was rated"
"$convert" -o "$dir/scan.cbom.json" "$dir/scan.xml" || die "the scan could not be converted; nothing was rated"
"$rate" --target "network $*" --output "$dir/rated.cdx.json" all --path "$dir/scan.cbom.json"
