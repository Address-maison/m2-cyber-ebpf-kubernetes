#!/bin/bash
# Usage : bash benchmarks/scripts/test-regle.sh benchmarks/policies/scenario-1-shell-interactif.yaml
# Applique une regle sans charge, surveille la machine 90 s, retire la regle.
set -u
F="${1:?fichier de regle}"
SEUIL=8
OUT=benchmarks/results/regles-une-par-une.txt
K="kubectl --request-timeout=20s"
$K get --raw='/readyz' > /dev/null 2>&1 || { echo "API non prete : abandon"; exit 1; }
echo "== $(date +%H:%M:%S) $F : charge avant = $(cut -d' ' -f1 /proc/loadavg)" | tee -a "$OUT"
$K apply -f "$F" > /dev/null
MAX=0
for i in 1 2 3 4 5 6 7 8 9; do
  sleep 10
  L=$(cut -d' ' -f1 /proc/loadavg)
  MAX=$(awk "BEGIN{print ($L>$MAX)?$L:$MAX}")
  if awk "BEGIN{exit !($L > $SEUIL)}"; then
    echo "charge $L au-dessus de $SEUIL : regle retiree par securite" | tee -a "$OUT"
    break
  fi
done
echo "charge max observee = $MAX" | tee -a "$OUT"
$K delete -f "$F" > /dev/null || echo "ATTENTION : retirer la regle a la main" | tee -a "$OUT"
sleep 60
echo "charge apres retrait = $(cut -d' ' -f1 /proc/loadavg)" | tee -a "$OUT"
