#!/usr/bin/env bash
# Runs every AFL++ fuzz target for a fixed time, in parallel, and reports crashes and hangs.
# Usage: scripts/fuzz.sh [seconds-per-target] [target...]
# FUZZ_DIR picks the fuzz crate (default fuzz), e.g. FUZZ_DIR=converters/nmap/fuzz scripts/fuzz.sh 60 nmap
# Needs: cargo install cargo-afl && cargo afl config --build --update
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../${FUZZ_DIR:-fuzz}"
SECS="${1:-600}"; shift || true
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(cbom policy redact certs nginx configs postgres docker k8s rulepack postfix binscan identify hello opensslcnf sshpubkey)
export PATH="$HOME/.cargo/bin:$PATH"
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 AFL_QUIET=1
cargo afl build --release
mkdir -p out
found() { find "out/$1/default/crashes" "out/$1/default/hangs" -type f -name 'id:*' 2>/dev/null | wc -l; }
# AFL refuses to start over the results of an earlier long run, so each target starts fresh.
# Earlier results are removed only when they hold no crash or hang: those must be looked at first.
for t in "${TARGETS[@]}"; do
  if [ "$(found "$t")" -gt 0 ]; then
    echo "$PWD/out/$t holds crashes or hangs from an earlier run: look at them, then remove it"
    exit 1
  fi
  rm -rf "out/$t"
done
stamp=$(mktemp)
trap 'rm -f "$stamp"' EXIT
for t in "${TARGETS[@]}"; do
  # A dictionary of the words the target looks for, when there is one.
  dict=()
  if [ -f "dict/$t.dict" ]; then dict=(-x "dict/$t.dict"); fi
  # -t 5000: a crash can take about 1 s when the system crash reporter (e.g. apport) is called;
  # with AFL's short default limit such crashes were filed as hangs.
  cargo afl fuzz -t 5000 -V "$SECS" ${dict[@]+"${dict[@]}"} -i "corpus/$t" -o "out/$t" "target/release/$t" > "out-$t.log" 2>&1 &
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
  # No stats file from this run means AFL did not start (see out-<target>.log): a failure, not a pass.
  [ "$s" -nt "$stamp" ] || { echo "$t: AFL did not run, see $PWD/out-$t.log"; status=1; }
  [ "$crashes" -eq 0 ] && [ "$hangs" -eq 0 ] || status=1
done
exit $status
