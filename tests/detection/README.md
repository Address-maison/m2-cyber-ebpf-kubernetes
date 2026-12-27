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

Les neuf tests vérifient notamment le dédoublonnage des alertes, le rattachement au pod et la restauration du fichier. La relecture recalcule chaque ligne du CSV à partir des actions et des traces. Si les tableaux sont identiques, `cmp` termine sans sortie. Les horaires et les répertoires temporaires diffèrent entre les deux séries.

## Préparer une mesure sur un laboratoire dédié

Le [laboratoire de référence](../../docs/lab-setup.md) fournit la configuration de kind et l’image Flask. Cette expérience utilise une instance locale isolée, un seul nœud de travail, le contexte `kind-securite-ebpf`, Tetragon 1.8.0 dans `kube-system` et le [déploiement Flask](../../infra/app/vuln-app.yaml) dans `demo`. L’image `vuln-app:0.1` doit être disponible sur le nœud. Garder l’application interne au cluster.

Employer un terminal Bash dédié avec le kubeconfig du laboratoire. Le bloc s’arrête si le contexte est différent ou si une politique existe déjà dans `demo`. Ne pas remplacer un agent partagé.

```bash
set -euo pipefail
test "$(kubectl config current-context)" = kind-securite-ebpf
kubectl -n demo rollout status deployment/vuln-app --timeout=90s
kubectl -n kube-system rollout status ds/tetragon --timeout=90s
test -z "$(kubectl -n demo get tracingpoliciesnamespaced -o name)"
test "$(find tetragon/policies -maxdepth 1 -name '*.yaml' | wc -l)" -eq 6
kubectl create --dry-run=server -f tetragon/policies/
kubectl create -f tetragon/policies/
kubectl create -f tests/detection/temoin.yaml
kubectl -n demo wait --for=condition=Ready pod/temoin-regles-e3 --timeout=90s
noeud=$(kubectl -n demo get pod temoin-regles-e3 -o jsonpath='{.spec.nodeName}')
test "$noeud" = "$(kubectl -n demo get pod -l app=vuln-app -o jsonpath='{.items[0].spec.nodeName}')"
```

## Vérifier le chargement des six politiques Tetragon

```bash
agent=$(kubectl -n kube-system get pod -l app.kubernetes.io/name=tetragon \
  --field-selector "spec.nodeName=$noeud" -o jsonpath='{.items[0].metadata.name}')
kubectl -n kube-system exec "$agent" -c tetragon -- tetra tracingpolicy list
```

Les six politiques doivent apparaître actives en mode `monitor_only`.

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
kubectl delete -f tetragon/policies/ --ignore-not-found
kubectl -n demo get pod
kubectl -n demo get tracingpoliciesnamespaced
kubectl -n kube-system get ds tetragon
```
