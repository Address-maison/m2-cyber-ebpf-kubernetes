# Reproduire les mesures de détection

Lancer les commandes depuis la racine du dépôt sous Linux ou Ubuntu WSL, avec Python 3.10 ou plus récent. La [fiche de résultats](../../docs/regles/detection-conteneurs.md) précise les limites de chaque règle.

## Vérifier les deux séries sans cluster

```bash
P=docs/regles/preuves/detection-e3
python3 -B tests/detection/test_mesures.py
python3 tests/detection/lire.py
python3 tests/detection/mesurer.py --relire "$P"
python3 tests/detection/mesurer.py --relire "$P/repetition"
cmp "$P/resultats.csv" "$P/repetition/resultats.csv"
```

Les sept tests vérifient notamment le dédoublonnage des alertes, le rattachement au pod et la restauration du fichier. La relecture recalcule chaque ligne du CSV à partir des actions et des traces. Si les tableaux sont identiques, `cmp` termine sans sortie. Les horaires et les répertoires temporaires diffèrent entre les deux séries.

## Préparer une mesure sur un laboratoire dédié

Le [laboratoire d’Astou](../../docs/lab-setup.md) fournit la configuration de kind et l’image Flask. Cette expérience utilise une instance locale isolée, un seul nœud de travail, le contexte `kind-securite-ebpf`, Tetragon 1.8.0 dans `kube-system` et le [déploiement Flask](../../infra/app/vuln-app.yaml) dans `demo`. L’image `vuln-app:0.1` doit être disponible sur le nœud. Garder l’application interne au cluster. La comparaison simultanée exige assez de mémoire pour les deux agents. Elle ne sert pas à mesurer leur consommation.

Employer un terminal Bash dédié avec le kubeconfig du laboratoire. Le bloc s’arrête si le contexte est différent, si une politique existe déjà dans `demo` ou si la version de Falco demandée est déjà déployée. Ne pas remplacer un agent partagé.

```bash
set -euo pipefail
test "$(kubectl config current-context)" = kind-securite-ebpf
kubectl -n demo rollout status deployment/vuln-app --timeout=90s
kubectl -n kube-system rollout status ds/tetragon --timeout=90s
test -z "$(kubectl -n demo get tracingpoliciesnamespaced -o name)"
test -z "$(helm list -n falco -q --filter '^comparaison-e3$')"
test "$(find tetragon/policies -maxdepth 1 -name '*.yaml' | wc -l)" -eq 6
kubectl create --dry-run=server -f tetragon/policies/
kubectl create -f tetragon/policies/
kubectl create -f tests/detection/temoin.yaml
kubectl -n demo wait --for=condition=Ready pod/temoin-regles-e3 --timeout=90s
noeud=$(kubectl -n demo get pod temoin-regles-e3 -o jsonpath='{.spec.nodeName}')
test "$noeud" = "$(kubectl -n demo get pod -l app=vuln-app -o jsonpath='{.items[0].spec.nodeName}')"
```

## Charger les règles de comparaison

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update falcosecurity
helm install comparaison-e3 falcosecurity/falco --version 9.2.2 \
  -n falco --create-namespace -f tests/detection/falco-values.yaml \
  --set-file 'customRules.detection-conteneurs\.yaml=falco/rules/detection-conteneurs.yaml' \
  --set-file 'customRules.comparaison-binta\.yaml=falco/rules/comparaison-binta.yaml' \
  --set-string "nodeSelector.kubernetes\.io/hostname=$noeud" --wait --timeout 5m
agent=$(kubectl -n kube-system get pod -l app.kubernetes.io/name=tetragon \
  --field-selector "spec.nodeName=$noeud" -o jsonpath='{.items[0].metadata.name}')
kubectl -n kube-system exec "$agent" -c tetragon -- tetra tracingpolicy list
kubectl -n falco logs ds/comparaison-e3-falco -c falco | grep -E 'schema validation|Opening|Falco version'
```

Les six politiques doivent apparaître actives en mode `monitor_only`. Falco doit valider les deux fichiers de règles et ouvrir la source système avec sa sonde modern BPF. Le fichier de valeurs limite les règles à celles de cette instance de comparaison.

## Lancer le lot et le vérifier

```bash
sortie="../essai-e3-$(date -u +%Y%m%dT%H%M%SZ)"
python3 tests/detection/mesurer.py "$sortie"
python3 tests/detection/mesurer.py --relire "$sortie"
cat "$sortie/resultats.csv"
```

Le script exige un dossier neuf. Le pod temporaire reste disponible au maximum 30 minutes. Le [générateur](activite.py) demande seulement les versions des deux programmes d’isolation, travaille dans un volume mémoire et vérifie la page d’accueil locale. Il n’effectue aucune tentative d’évasion. Le [collecteur](mesurer.py) compare les horodatages UTC et contrôle le contexte, les chemins et les octets écrits. Une erreur de collecte doit être examinée avant d’interpréter un taux nul.

## Retirer les ressources de cet essai

Après une installation complète dans le laboratoire vide décrit ci-dessus, utiliser le même contexte et les mêmes manifestes. En cas d’installation partielle, ne retirer que les ressources créées pendant cet essai.

```bash
test "$(kubectl config current-context)" = kind-securite-ebpf
kubectl -n demo delete pod temoin-regles-e3 --ignore-not-found
helm uninstall comparaison-e3 -n falco --wait --timeout 120s
kubectl delete -f tetragon/policies/ --ignore-not-found
kubectl -n demo get pod
kubectl -n demo get tracingpoliciesnamespaced
kubectl -n kube-system get ds tetragon
helm list -n falco -q
```
