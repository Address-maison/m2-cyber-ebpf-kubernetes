#!/bin/bash
# Usage : bash benchmarks/scripts/run-k6.sh <config> <numero_run>
# Exemple : bash benchmarks/scripts/run-k6.sh baseline 1
set -euo pipefail

CONFIG="${1:?config (ex: baseline, tetragon-0r)}"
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
kubectl delete job k6-web -n "$NS" --ignore-not-found
kubectl create configmap k6-script -n "$NS" --from-file=benchmarks/k6/web-load.js --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f benchmarks/k6/k6-job.yaml
kubectl wait --for=condition=complete job/k6-web -n "$NS" --timeout=300s

kubectl logs job/k6-web -n "$NS" > "$BASE.log"
sed -n '/RESULT_JSON_START/{n;p}' "$BASE.log" > "$BASE.json"
echo "Resultat : $BASE.json"
cat "$BASE.json"
