#!/usr/bin/env sh
# Runs fuzz targets for a fixed time: one per CI job, or all of them in parallel locally
# (`cargo xtask ci` runs the same line as CI, with $TARGET unset).
#
#   sh scripts/fuzz.sh [SECONDS] [TARGET...]
#
# The committed corpus fuzz/corpus/<target> is only *read*. libFuzzer writes every new input
# into the first corpus directory it is given, so that is fuzz/target/corpus/<target>
# (ignored); a run never leaves thousands of files in the working tree. To keep a find, merge
# it: see fuzz/README.md. A crash, or an input running over 10 s, lands in
# fuzz/artifacts/<target>/ and fails the run.
set -eu

seconds="${1:-60}"
[ "$#" -gt 0 ] && shift
targets="${*:-frame payload engine websocket handshake generated}"

cd "$(dirname "$0")/../fuzz"
if ! cargo +nightly fuzz --version >/dev/null 2>&1; then
    echo "skip: cargo-fuzz for the nightly toolchain is not installed"
    exit 0
fi

# Build first, so the parallel runs below do not race for the build lock. (`cargo fuzz build`
# takes at most one target name.)
for target in $targets; do
    cargo +nightly fuzz build "$target"
done

failed=""
pids=""
for target in $targets; do
    mkdir -p "target/corpus/$target"
    cargo +nightly fuzz run "$target" "target/corpus/$target" "corpus/$target" -- \
        -max_total_time="$seconds" -timeout=10 -print_final_stats=1 >"target/fuzz-$target.log" 2>&1 &
    pids="$pids $!:$target"
done
for entry in $pids; do
    pid="${entry%%:*}"
    target="${entry#*:}"
    if wait "$pid"; then
        echo "ok    $target ($(grep -m1 'stat::number_of_executed_units' "target/fuzz-$target.log" | awk '{print $2}') runs in ${seconds}s)"
    else
        echo "FAIL  $target — fuzz/target/fuzz-$target.log, crash input in fuzz/artifacts/$target/"
        tail -n 40 "target/fuzz-$target.log"
        failed="$failed $target"
    fi
done
[ -z "$failed" ] || { echo "fuzzing failed:$failed"; exit 1; }
