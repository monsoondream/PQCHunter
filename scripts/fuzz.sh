#!/usr/bin/env bash
# Runs every AFL++ fuzz target for a fixed time, in parallel, and reports crashes and hangs.
# Usage: scripts/fuzz.sh [seconds-per-target] [target...]
# Needs: cargo install cargo-afl && cargo afl config --build --update
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../fuzz"
SECS="${1:-600}"; shift || true
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(policy redact certs nginx configs postgres docker k8s rulepack postfix binscan identify hello opensslcnf sshpubkey)
export PATH="$HOME/.cargo/bin:$PATH"
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 AFL_QUIET=1
cargo afl build --release
mkdir -p out
for t in "${TARGETS[@]}"; do
  # -t 5000: a crash can take about 1 s when the system crash reporter (e.g. apport) is called;
  # with AFL's short default limit such crashes were filed as hangs.
  cargo afl fuzz -t 5000 -V "$SECS" -i "corpus/$t" -o "out/$t" "target/release/$t" > "out-$t.log" 2>&1 &
done
wait
status=0
for t in "${TARGETS[@]}"; do
  s="out/$t/default/fuzzer_stats"
  crashes=$(find "out/$t/default/crashes" -type f -name 'id:*' 2>/dev/null | wc -l)
  hangs=$(find "out/$t/default/hangs" -type f -name 'id:*' 2>/dev/null | wc -l)
  execs=$(awk -F: '/^execs_done/{gsub(/ /,"",$2);print $2}' "$s" 2>/dev/null || echo 0)
  paths=$(awk -F: '/^corpus_count/{gsub(/ /,"",$2);print $2}' "$s" 2>/dev/null || echo 0)
  printf '%-10s execs=%-10s corpus=%-6s crashes=%s hangs=%s\n' "$t" "$execs" "$paths" "$crashes" "$hangs"
  # No stats file means AFL did not start (see out-<target>.log): that is a failure, not a pass.
  [ -f "$s" ] || { echo "$t: AFL did not run, see fuzz/out-$t.log"; status=1; }
  [ "$crashes" -eq 0 ] && [ "$hangs" -eq 0 ] || status=1
done
exit $status
