#!/bin/sh
# Proves one rule of verify/<RULE>/ with cargo-anneal and judges each run by its receipt, never
# by the exit code alone.
#
#   scripts/verify.sh RULE        for example: scripts/verify.sh seen
#
# 1. The real crate: the proof must be accepted (status selected_unit_verified for the path in
#    verify/RULE/select, no taint reasons, a sandbox, only Lean's standard axioms).
# 2. Each patch in verify/RULE/wrong/ (a wrong version of the function), on a copy of the
#    workspace: the proof must fail (status proof_failed). A refusal to read the crate, or a
#    failure with a reason such as a resource limit, is not counted as caught.
# 3. Each patch in verify/RULE/same/ (the function written another way, same results): accepted.
# 4. The record of the run (tool, statement, result) must equal verify/RULE/record.json.
#
# Needs Linux x86_64, cargo-anneal (the version in record.json), jq, git and GNU tar.
# Receipts and copies go to a scratch folder that is removed at the end.
# Exit: 0 all passed, 1 a check failed, 2 wrong use or a missing tool.
set -eu

CRATE=crates/pqchunter-core
AXIOMS='["propext","Classical.choice","Quot.sound"]'

die() {
    echo "verify.sh: $*" >&2
    exit 2
}

[ "$#" -eq 1 ] || die "usage: scripts/verify.sh RULE"
case "$1" in
    '' | *[!a-z0-9_-]*) die "a rule name is lower-case letters, digits, '-' and '_'" ;;
esac
for tool in cargo jq git tar; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is needed"
done

root=$(cd "$(dirname "$0")/.." && pwd)
rule="$root/verify/$1"
for f in select Spec.lean Proof.lean record.json; do
    [ -f "$rule/$f" ] || die "verify/$1/$f is missing"
done
path=$(head -n 1 "$rule/select")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 1' INT TERM
failed=0

# Runs the proof on the workspace at $1 and writes the receipt to $2.
prove() {
    cargo anneal verify --manifest-path "$1/$CRATE/Cargo.toml" --no-default-features \
        --proof-dir "$rule" --select "$path" --receipt-out "$2" >"$2.log" 2>&1 || true
    [ -f "$2" ] || echo '{"status":"no receipt"}' >"$2"
}

accepted() {
    jq -e --arg path "$path" --argjson axioms "$AXIOMS" '
        .status == "selected_unit_verified" and ([.selected[]?.path] == [$path])
        and (.taint_reasons == []) and ((.elaboration_sandbox // "none") != "none")
        and (((.audit.axioms // ["missing"]) - $axioms) | length == 0)' "$1" >/dev/null
}

caught() {
    jq -e '.status == "proof_failed" and (has("reason") | not)' "$1" >/dev/null
}

# Copies the workspace's tracked files, as they are now, to $1 and applies the patch $2.
patched() {
    mkdir "$1"
    git -C "$root" ls-files -z | tar -C "$root" --null -T - -cf - | tar -C "$1" -xf -
    (cd "$1" && git apply "$2") || { echo "FAIL $(basename "$2"): the patch does not apply; update it"; return 1; }
}

result() {
    echo "$1 $2: status $(jq -r '.status' "$3")"
    [ "$1" = ok ] || failed=1
}

prove "$root" "$scratch/real.json"
if accepted "$scratch/real.json"; then result ok "the real crate" "$scratch/real.json"; else result FAIL "the real crate" "$scratch/real.json"; fi

n=0
for kind in wrong same; do
    found=0
    for patch in "$rule/$kind"/*.patch; do
        [ -f "$patch" ] || continue
        found=1
        n=$((n + 1))
        name="$kind/$(basename "$patch" .patch)"
        patched "$scratch/copy$n" "$patch" || { failed=1; continue; }
        prove "$scratch/copy$n" "$scratch/$n.json"
        if [ "$kind" = wrong ] && caught "$scratch/$n.json"; then
            result ok "$name (proof fails)" "$scratch/$n.json"
        elif [ "$kind" = same ] && accepted "$scratch/$n.json"; then
            result ok "$name (proof holds)" "$scratch/$n.json"
        else
            result FAIL "$name" "$scratch/$n.json"
        fi
        rm -rf "$scratch/copy$n"
    done
    # A rule without patches would check nothing about them: at least one of each is needed.
    [ "$found" -eq 1 ] || { echo "FAIL verify/$1/$kind/ has no patch"; failed=1; }
done

# What was proven, with what: compared with the committed record.
version=$(cargo anneal --version | awk '{print $2}')
spec=$(sha256sum "$rule/Spec.lean" | awk '{print $1}')
jq --arg version "$version" --arg spec "$spec" '{
    anneal: $version, capture_program_sha256: .capture_binary_sha256, spec_sha256: $spec,
    selected: [.selected[]?.path], status: .status, axioms: .audit.axioms }' "$scratch/real.json" >"$scratch/record.json"
if cmp -s "$scratch/record.json" "$rule/record.json"; then
    echo "ok record.json"
else
    echo "FAIL record.json differs from this run (the statement or the tool changed; review, then copy):"
    cat "$scratch/record.json"
    failed=1
fi

if [ "$failed" -eq 0 ]; then echo "verify $1: all checks passed"; else echo "verify $1: FAILED"; fi
exit "$failed"
