#!/usr/bin/env bash
# Exclusivement pour le namespace jetable du laboratoire E3.
set -euo pipefail
cd "$(dirname "$0")"
ns=e3-remediation
test "$(kubectl config current-context)" = kind-securite-ebpf
mkdir -p .essais
id=.essais/namespace.uid
verifier_espace() {
  test -s "$id"
  test "$(kubectl get ns "$ns" -o jsonpath='{.metadata.uid}')" = "$(cat "$id")"
  test "$(kubectl get ns "$ns" -o jsonpath='{.metadata.labels.projet}')" = "$ns"
}
case "$1" in
  image)
    test -n "$2"
    mkdir -p .essais/image
    CGO_ENABLED=0 go build -trimpath -o .essais/image/temoin ./cmd/temoin
    docker build --network none -t e3-temoin:1 -f Dockerfile .essais/image
    kind load docker-image --name "$2" e3-temoin:1
    ;;
  installer)
    test -z "$(kubectl get ns "$ns" --ignore-not-found -o name)"
    kubectl create -f espace.yaml -o jsonpath='{.metadata.uid}' > "$id"
    verifier_espace
    kubectl create -f laboratoire.yaml -f quarantaine.yaml -f observation.yaml
    kubectl -n "$ns" rollout status deploy/e3-cible --timeout=90s
    kubectl -n "$ns" wait --for=condition=Ready pod/e3-temoin --timeout=90s
    ;;
  bloquer)
    verifier_espace
    kubectl create -f blocage.yaml
    ;;
  observer)
    verifier_espace
    kubectl delete -f blocage.yaml -f override-optionnel.yaml --ignore-not-found
    ;;
  retirer)
    verifier_espace
    kubectl delete -f blocage.yaml -f override-optionnel.yaml -f observation.yaml \
      -f quarantaine.yaml -f laboratoire.yaml --ignore-not-found --timeout=60s
    verifier_espace
    test -z "$(kubectl -n "$ns" get pods,deployments,networkpolicies,tracingpoliciesnamespaced -o name)"
    printf '{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"%s"}}' "$(cat "$id")" |
      kubectl delete --raw="/api/v1/namespaces/$ns" -f - >/dev/null
    kubectl wait --for=delete "namespace/$ns" --timeout=90s
    ;;
  *) echo 'Usage : bash labo.sh image NOM_KIND | installer | bloquer | observer | retirer' >&2; exit 2 ;;
esac
