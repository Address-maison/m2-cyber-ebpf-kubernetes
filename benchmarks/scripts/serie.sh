#!/bin/bash
# Usage : bash benchmarks/scripts/serie.sh k6 <nom>    ou    bash benchmarks/scripts/serie.sh exec <nom>
set -u
TYPE="${1:?k6 ou exec}"
NOM="${2:?nom de la serie}"
for i in 0 1 2 3 4 5; do
  if [ "$TYPE" = "k6" ]; then
    bash benchmarks/scripts/run-k6.sh "$NOM" "$i" || exit 1
  else
    bash benchmarks/scripts/run-exec.sh "exec-$NOM" "$i" || exit 1
  fi
  sleep 45
done
