#!/usr/bin/env bash
# Simulation sans privilèges sur le cluster local de sécurité des conteneurs.
set -euo pipefail
ctx=kind-securite-ebpf
ns=simulation-s5
rep=$(cd "$(dirname "$0")" && pwd)
[[ "$(kubectl config current-context)" == "$ctx" ]] || { echo "Contexte inattendu" >&2; exit 1; }
k=(kubectl --context "$ctx" --request-timeout=90s)
[[ -z "$("${k[@]}" get namespace "$ns" --ignore-not-found -o name)" ]] || {
    echo "Namespace déjà présent. Arrêt sans modification." >&2; exit 1;
}
capture=$(mktemp)
flux=""
arreter_flux() {
    if [[ -n "$flux" ]]; then
        kill "$flux" 2>/dev/null || true
        wait "$flux" 2>/dev/null || true
        flux=""
    fi
}
nettoyer() {
    arreter_flux
    rm -f -- "$capture"
    "${k[@]}" delete namespace "$ns" --wait=true --timeout=75s
}

date -u '+%FT%TZ'
echo "Contexte $ctx"
"${k[@]}" create namespace "$ns"
trap nettoyer EXIT
"${k[@]}" label namespace "$ns" pod-security.kubernetes.io/enforce=restricted \
    pod-security.kubernetes.io/enforce-version=v1.32
"${k[@]}" -n "$ns" create configmap simulateur --from-file="$rep/simulation-s5.py"
"${k[@]}" create -f "$rep/pod-simulation-s5.yaml"
"${k[@]}" -n "$ns" wait --for=condition=Ready pod/exercice-s5 --timeout=75s
noeud=$("${k[@]}" -n "$ns" get pod exercice-s5 -o jsonpath='{.spec.nodeName}')
agent=$("${k[@]}" -n kube-system get pod -l app.kubernetes.io/name=tetragon \
    --field-selector "spec.nodeName=$noeud" -o jsonpath='{.items[0].metadata.name}')
echo "Nœud $noeud | agent $agent"
"${k[@]}" -n kube-system exec "$agent" -c tetragon -- tetra status
"${k[@]}" -n kube-system exec "$agent" -c tetragon -- tetra getevents \
    -o compact --color never --timestamps --namespace "$ns" > "$capture" &
flux=$!
sleep 4
kill -0 "$flux"
"${k[@]}" -n "$ns" exec exercice-s5 -- /usr/local/bin/python -I -B /exercice/simulation-s5.py
for i in {1..70}; do
    grep -q 'process .*simulation-s5\.py socket-fictif' "$capture" && break
    sleep 1
done
sleep 2
arreter_flux
echo "--- Événements Tetragon filtrés sur /exercice/simulation-s5.py ---"
sed -n '\|/exercice/simulation-s5\.py|{s/[[:space:]]*$//;p;}' "$capture"
for cas in temoin privileges-simules mount-fictif nsenter-fictif socket-fictif; do
    grep -q "process .*simulation-s5.py $cas" "$capture" || {
        echo "Processus absent de la capture : $cas" >&2; exit 1;
    }
done
date -u '+%FT%TZ'
