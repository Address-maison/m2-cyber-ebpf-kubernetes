#!/usr/bin/env bash
# Démonstration complémentaire de N3 avec un déclencheur séparé du contrôleur.
set -euo pipefail
cd "$(dirname "$0")"
ns=e3-remediation
test "$(kubectl config current-context)" = kind-securite-ebpf
test -s .essais/namespace.uid
test "$(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}')" = "$(cat .essais/namespace.uid)"
d=$1
test ! -e "$d"
log=$(mktemp .essais/veille.XXXXXX)
./e3 -mode n3 "$d" >"$log" 2>&1 &
pid=$!
for i in {1..60}; do
  if grep -q '^Ecoute Tetragon : n3' "$log"; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then cat "$log"; exit 1; fi
  sleep 1
done
if ! grep -q '^Ecoute Tetragon : n3' "$log"; then
  echo "Écoute indisponible. Aucun signal émis." >&2
  exit 1
fi
echo "Ecriture declenchee depuis un second processus (octets)"
kubectl -n "$ns" exec deployment/e3-cible -- /service signal
wait "$pid" || { cat "$log"; exit 1; }
cat "$log"
afficher(){
  kubectl -n "$ns" get pod -l app=e3-cible -o custom-columns=NAME:.metadata.name,QUARANTAINE:.metadata.labels.quarantaine
}
afficher
./e3 -mode liberer "$d"
afficher
