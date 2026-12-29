#!/usr/bin/env bash
# S6 : modifier puis rétablir uniquement un fichier témoin neuf.
set -euo pipefail
ctx=kind-securite-ebpf
[[ "$(kubectl config current-context)" == "$ctx" ]] || { echo "Contexte inattendu" >&2; exit 1; }
k=(kubectl --context "$ctx" -n demo)
pod=$("${k[@]}" get pod -l app=vuln-app -o jsonpath='{.items[0].metadata.name}')
[[ "$pod" == vuln-app-* ]]
[[ "$("${k[@]}" get pod "$pod" -o jsonpath='{.spec.containers[0].image}')" == vuln-app:0.1 ]]
date -u '+%FT%TZ'
echo "Cible demo/$pod"
"${k[@]}" exec -i "$pod" -- sh -es <<'POD'
dir=$(mktemp -d /tmp/e3-s6.XXXXXXXX)
f="$dir/application.conf"
trap 'rm -f -- "$f"; rmdir -- "$dir"' EXIT
printf 'couleur=bleu\n' | tee "$f" >/dev/null
avant=$(sha256sum "$f")
echo "Avant : $avant"
cat "$f"
printf 'couleur=vert\n' | tee "$f" >/dev/null
pendant=$(sha256sum "$f")
echo "Après modification : $pendant"
cat "$f"
test "$avant" != "$pendant"
printf 'couleur=bleu\n' | tee "$f" >/dev/null
apres=$(sha256sum "$f")
echo "Après restauration : $apres"
cat "$f"
test "$avant" = "$apres"
rm -- "$f"
rmdir -- "$dir"
trap - EXIT
test ! -e "$dir"
echo "Modification et restauration vérifiées. Répertoire témoin supprimé."
POD
date -u '+%FT%TZ'
