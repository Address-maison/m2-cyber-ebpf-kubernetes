#!/bin/bash
# Usage : bash benchmarks/scripts/run-exec.sh <config> <numero_run>
# Exemple : bash benchmarks/scripts/run-exec.sh exec-tetragon-s1 1
set -euo pipefail
AVAIL=$(df --output=avail -BG / | tail -1 | tr -dc 0-9); if [ "$AVAIL" -lt 5 ]; then echo "Espace disque insuffisant ($AVAIL Go)"; exit 1; fi

CONFIG="${1:?config (ex: exec-tetragon-s1)}"
RUN="${2:?numero du run}"
NS=demo
OUT_DIR="benchmarks/results/raw"
STAMP=$(date +%Y%m%d-%H%M%S)
BASE="$OUT_DIR/${STAMP}_${CONFIG}_run${RUN}"
mkdir -p "$OUT_DIR"

{
  echo "date=$STAMP config=$CONFIG run=$RUN"
  free -h | sed -n '2p'
} > "$BASE.context.txt"
bash benchmarks/scripts/precheck.sh >> "$BASE.context.txt" || { echo "Cluster non pret : essai annule"; exit 1; }

kubectl delete job exec-load -n "$NS" --ignore-not-found
kubectl apply -f benchmarks/exec/exec-job.yaml
kubectl wait --for=condition=complete job/exec-load -n "$NS" --timeout=300s
kubectl logs job/exec-load -n "$NS" > "$BASE.log"
N=$(grep '^RESULT_EXECS=' "$BASE.log" | cut -d= -f2)
echo "{\"execs\":$N,\"execs_per_s\":$(awk "BEGIN{print $N/60}")}" > "$BASE.json"
cat "$BASE.json"
