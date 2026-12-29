#!/bin/bash
# Ajoute les regles une a une (cumul), sans charge, avec garde sur la charge de la machine
set -u
K="kubectl --request-timeout=20s"
SEUIL=8
OUT=benchmarks/results/regles-cumul.txt
FICHIERS="scenario-1-shell-interactif scenario-2-lecture-fichiers-sensibles scenario-6-ecriture-configuration scenario-4-telechargement-tmp scenario-5-isolation scenario-3-reverse-shell"
nettoyer() { $K delete -f benchmarks/policies/ > /dev/null 2>&1; echo "regles retirees" | tee -a "$OUT"; }
trap nettoyer EXIT
$K get --raw='/readyz' > /dev/null 2>&1 || { echo "API non prete"; exit 1; }
echo "== $(date +%H:%M:%S) debut, charge = $(cut -d' ' -f1 /proc/loadavg)" | tee -a "$OUT"
N=0
for f in $FICHIERS; do
  N=$((N+1))
  $K apply -f benchmarks/policies/$f.yaml > /dev/null
  NB=6
  [ "$N" -eq 6 ] && NB=12
  MAX=0
  for i in $(seq 1 $NB); do
    sleep 10
    L=$(cut -d' ' -f1 /proc/loadavg)
    MAX=$(awk "BEGIN{print ($L>$MAX)?$L:$MAX}")
    if awk "BEGIN{exit !($L > $SEUIL)}"; then
      echo "regle $N ($f) : charge $L > $SEUIL, arret" | tee -a "$OUT"
      exit 1
    fi
  done
  echo "$(date +%H:%M:%S) $N regle(s) actives, derniere : $f ; charge max = $MAX" | tee -a "$OUT"
done
TPOD=$($K get pods -n kube-system -o wide | grep tetragon | grep ebpf-lab-worker | grep -v operator | awk '{print $1}')
$K exec -n kube-system -c tetragon "$TPOD" -- tetra tracingpolicy list 2>&1 | tee -a "$OUT"
echo "6 regles actives : OK" | tee -a "$OUT"
