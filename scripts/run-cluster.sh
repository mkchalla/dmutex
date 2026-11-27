#!/usr/bin/env bash
# Bootstraps and runs a local 3-node dmutex cluster.
#   scripts/run-cluster.sh            # start (bootstraps on first run)
#   scripts/run-cluster.sh stop       # stop all nodes
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=${DMUTEX_DIR:-cluster}
BIN=target/release

if [[ "${1:-}" == "stop" ]]; then
  for f in "$DIR"/node*.pid; do [[ -f $f ]] && kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done
  echo "stopped"; exit 0
fi

cargo build --release -q
[[ -f "$DIR/node1.toml" ]] || $BIN/dmutex-admin init-cluster --nodes 3 --out "$DIR" --clients alice,bob
for i in 1 2 3; do
  RUST_LOG=${RUST_LOG:-info} nohup $BIN/dmutex-server --config "$DIR/node$i.toml" > "$DIR/node$i.log" 2>&1 &
  echo $! > "$DIR/node$i.pid"
done
sleep 1.5
cat <<MSG
cluster running (logs: $DIR/node*.log). Try:
  export DMUTEX_NODES=127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003
  export DMUTEX_CA=$DIR/certs/ca.pem DMUTEX_CERT=$DIR/certs/alice.pem DMUTEX_KEY=$DIR/certs/alice.key
  $BIN/dmutex-cli status
  $BIN/dmutex-cli acquire my-lock --ttl-ms 60000
MSG
