#!/usr/bin/env bash
# Usage: ./run.sh            (needs a recent stable Rust and a C compiler)
#        ROUNDS=10 COUNT=500000 ./run.sh
# Everything stays on 127.0.0.1. Run it on an idle machine.
set -euo pipefail
cd "$(dirname "$0")"
ROUNDS=${ROUNDS:-5}
export COUNT=${COUNT:-200000}
mkdir -p results

echo "== machine"
{ uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo || true; rustc --version; } | tee results/machine.txt

cargo build --release --locked
cargo bench --locked --bench codec --no-run

echo "== codec (time per PDU, then PDU per second)"
cargo bench --locked --bench codec -- --warm-up-time 1 --measurement-time 3 --noplot 2>/dev/null |
  tee results/codec.txt | grep -E '^(submit|deliver)|time:|thrpt:'

echo "== TCP round trips: $ROUNDS rounds of $COUNT submit_sm, window 64"
: > results/loopback.tsv
for ((i = 0; i < ROUNDS; i++)); do
  for sessions in 1 2 4; do
    # The two crates take turns, so that a slow moment of the machine hits both.
    for pair in smppkit:smppkit smpp34:smpp34 smppkit:smpp34 smpp34:smppkit; do
      CLIENT=${pair%:*} SERVER=${pair#*:} SESSIONS=$sessions \
        timeout 120 target/release/smppkit-bench >> results/loopback.tsv
    done
  done
done

printf 'client\tserver\tclients\tmedian/s\tmin\tmax\tcpu_us/msg\terrors\n'
sort -t$'\t' -k3,3n -k1,1 -k2,2 -k5,5n results/loopback.tsv | awk -F'\t' '
  function flush() { if (n) printf "%s\t%d\t%d\t%d\t%.1f\t%d\n", key, v[int((n+1)/2)], v[1], v[n], cpu/n, err }
  { k = $1 "\t" $2 "\t" $3
    if (k != key) { flush(); key = k; n = cpu = err = 0 }
    v[++n] = $5; cpu += $6 + $7; err += $8 }
  END { flush() }' | tee results/loopback.txt
