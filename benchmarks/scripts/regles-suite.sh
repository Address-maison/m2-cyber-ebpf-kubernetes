#!/bin/bash
# Teste les regles 2 a 5 une par une, avec arret si la garde de charge se declenche
for f in 2-lecture-fichiers-sensibles 3-reverse-shell 4-telechargement-tmp 5-isolation; do
  bash benchmarks/scripts/test-regle.sh benchmarks/policies/scenario-$f.yaml
  if tail -4 benchmarks/results/regles-une-par-une.txt | grep -q "securite"; then
    echo "ARRET : la regle $f a declenche la garde"
    exit 1
  fi
  until awk "BEGIN{exit !($(cut -d' ' -f1 /proc/loadavg) < 3)}"; do sleep 15; done
done
echo "Regles 2 a 5 : OK"
