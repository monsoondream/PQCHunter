#!/bin/sh
# Fails when a binary is larger than its budget, so CI catches a build that grew too much.
# Usage: scripts/size-check.sh <binary> <budget in bytes>
# Exit: 0 within budget, 1 over budget, 2 bad arguments or no such file.
# Also adds the line to the GitHub step summary when $GITHUB_STEP_SUMMARY is set.
usage() {
    echo "usage: size-check.sh <binary> <budget in bytes> (binary must exist)" >&2
}
# Any failed check, the budget's included, shows the usage: that is what || is for here.
# shellcheck disable=SC2015
[ $# -eq 2 ] && [ -f "$1" ] && case $2 in '' | *[!0-9]*) false ;; esac || { usage; exit 2; }
size=$(wc -c < "$1" | tr -d ' ')
[ "$size" -le "$2" ] && verdict=ok || verdict="OVER BUDGET by $((size - $2)) bytes"
line="$1: $size bytes, budget $2: $verdict"
echo "$line"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "- $line" >> "$GITHUB_STEP_SUMMARY"
[ "$verdict" = ok ]
