# Habib, étudiant 3 — détection, remédiation et coût des agents

Le [bilan des quinze séries](resultats/synthese.md) compare une référence sans agent à Tetragon et Falco, installés successivement. Les résultats décrivent un laboratoire WSL2. La baisse de débit mesurée ne permet pas de confirmer l’objectif de faible impact sur cette charge.

## Périmètre et preuves

- [Relecture du scénario 4](../scenarios/scenario-4-telechargement-tmp.md). La capture de l’équipe ne prouve pas l’exécution du fichier. Aucun événement d’origine n’a été modifié. Le fichier de preuve du scénario 3 était vide sur la branche de départ. Aucun résultat ne lui est attribué.
- [Tetragon](resultats/detection-tetragon.txt) et [Falco](resultats/detection-falco.txt). Comparaison sur trois signaux et trois témoins bénins par agent. Les actions sont séparées pour contrôler le compteur NPOST de la politique sur le worker et les alertes JSON de Falco. Le délai de collecte de deux secondes ne mesure pas une latence de détection.
- [Événements noyau](resultats/kprobes.txt). L’extrait du flux gRPC de Tetragon contient l’horodatage, la politique, la fonction, les arguments du hook et le nom du pod. La dernière valeur `None` traduit un nom de pod absent. Le filtre de la politique est vérifié séparément par le contrôle hors cible. Ne pas dépendre exclusivement du conteneur export-stdout, dont les filtres par défaut peuvent omettre les événements sans namespace.
- [Blocage](resultats/blocage.txt). Le témoin fictif reste lisible avant et après le test. Le refus EACCES est vérifié pendant le test, avec un processus de contrôle autorisé. Le test évite toute lecture réelle de secrets.
- [Quarantaine](resultats/quarantaine.txt). Les deux pods ouvrent des connexions TCP directes, sans DNS, vers les ports 5000 et 8081. Le script exige une expiration dans les deux sens et un rétablissement après retrait. Le contrôle porte sur ces nouvelles connexions. Il ne prouve pas la coupure de sessions déjà établies.

## Reproduction dans un cluster jetable

Depuis la racine du dépôt sous Linux ou WSL2 avec Docker, kind, kubectl, Helm 3 et Python 3.10 ou supérieur. Prévoir un noyau avec BTF. L’essai du 23 décembre 2026 a utilisé WSL2 6.6.87.2, 12 processeurs logiques, 7,4 Gio de mémoire, Docker 27.3.1, kind 0.27.0, Kubernetes 1.32.2, Helm 3.17.3 et Python 3.10.12.

Les commandes créent un cluster séparé du lab collectif. Utiliser un terminal Bash neuf et garder le même terminal. Les scripts visent uniquement le contexte kind-e3-lab. Ne pas appliquer lab.yaml au namespace demo du groupe, car le label de la cible y est identique. Le serveur interne ne prend aucune commande en entrée, ne monte pas de jeton Kubernetes et utilise un compte non privilégié.

### 1. Référence et réseau

```bash
set -euo pipefail
export KUBECONFIG="$(mktemp -d)/e3.kubeconfig"
out="resultats-locaux/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
kind create cluster --name e3-lab --image kindest/node:v1.32.2 --config infra/kind-config.yaml --wait 180s
kubectl wait --for=condition=Ready nodes --all --timeout=180s
kubectl apply -f benchmarks/e3/lab.yaml
kubectl wait -n demo --for=condition=Ready pods --all --timeout=180s
python3 benchmarks/e3/mesure.py reference "$out"
python3 benchmarks/e3/quarantaine.py | tee "$out/quarantaine.txt"
```

La machine de mesure utilisait l’image python:3.11-slim déjà chargée sur le worker (ID local 9d7e0f964ba1). Le tag peut évoluer. En cas de registre lent, utiliser `kind load docker-image python:3.11-slim --name e3-lab --nodes e3-lab-worker` après création si l’image est déjà présente dans Docker.

### 2. Détection et blocage avec Tetragon

```bash
helm install tetragon https://helm.cilium.io/tetragon-1.8.0.tgz -n kube-system --wait --timeout 10m
kubectl -n kube-system rollout status ds/tetragon --timeout=180s
kubectl create -f tetragon/e3/detection.yaml
worker=$(kubectl -n demo get pod vuln-app-e3 -o jsonpath='{.spec.nodeName}')
agent=$(kubectl -n kube-system get pod --field-selector "spec.nodeName=$worker" -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$')
for i in {1..30}; do
  kubectl -n kube-system exec "$agent" -c tetragon -- tetra tp list | grep -E 'e3-detection.*enabled' && break
  sleep 2
done
python3 benchmarks/e3/blocage.py | tee "$out/blocage.txt"
python3 benchmarks/e3/mesure.py tetragon "$out"
python3 benchmarks/e3/detection.py tetragon | tee "$out/detection-tetragon.txt"
kubectl delete -f tetragon/e3/detection.yaml
helm uninstall tetragon -n kube-system --wait
kubectl wait -n kube-system --for=delete pod -l app.kubernetes.io/name=tetragon --timeout=180s
```

Pour observer les chemins en direct, avant le test de détection, ouvrir un autre terminal pointant sur le même kubeconfig et lancer `kubectl -n kube-system exec -c tetragon NOM_DU_POD_WORKER -- tetra getevents -e PROCESS_KPROBE --policy-names e3-detection`. Ne partager que les champs utiles de la politique E3.

### 3. Falco et synthèse

```bash
helm install falco https://github.com/falcosecurity/charts/releases/download/falco-9.2.2/falco-9.2.2.tgz \
  -n falco --create-namespace -f falco/e3-values.yaml --wait --timeout 15m
kubectl -n falco rollout status ds/falco --timeout=180s
python3 benchmarks/e3/mesure.py falco "$out"
python3 benchmarks/e3/detection.py falco | tee "$out/detection-falco.txt"
python3 benchmarks/e3/synthese.py "$out" | tee "$out/synthese.md"
```

Le téléchargement et la vérification des artefacts ont dépassé le délai initial de cinq minutes de Helm. Les deux pods ont ensuite atteint Ready, sans redémarrage, avant la campagne. La procédure prévoit désormais quinze minutes. Falco 0.45.2 utilise modern_ebpf et le plugin container 0.7.6. Seules les règles E3 du répertoire rules.d sont chargées. Le champ evt.dir des règles testées produit un avertissement de dépréciation avec cette version.

Pour retirer uniquement ce laboratoire après conservation des résultats, utiliser `kind delete cluster --name e3-lab` depuis le même terminal. Les scripts de blocage et de quarantaine retirent leurs labels et règles dans des blocs finally.

## Méthode de calcul et limites

Un client envoie une requête à la fois au Service interne. Chaque réponse HTTP 200 doit contenir exactement OK. La cible lance /usr/bin/true par requête pour solliciter les événements d’exécution. Aucune charge n’est envoyée à une adresse choisie par l’utilisateur. Cette cible de mesure ne reproduit pas toute l’application Flask de l’équipe.

Chaque phase comprend une chauffe de 5 s, puis 5 séries de 20 s. Les fichiers [sans agent](resultats/reference.csv), [Tetragon](resultats/tetragon.csv) et [Falco](resultats/falco.csv) conservent les valeurs par série. Le débit divise les succès par la durée réelle. Les percentiles prennent le rang supérieur dans les latences triées des succès. La synthèse calcule la moyenne et l’écart-type d’échantillon par phase, puis 100 × (moyenne avec agent / référence − 1).

Les valeurs CPU dérivent de la différence des compteurs usageCoreNanoSeconds divisée par la durée entre les deux horodatages du conteneur et par 10⁶. La mémoire est la moyenne des workingSetBytes aux deux extrémités, en Mio. Les compteurs du [kubelet](https://kubernetes.io/docs/reference/instrumentation/node-metrics/) sont échantillonnés et peuvent être décalés par rapport à la charge. La somme couvre les deux pods DaemonSet et leurs conteneurs auxiliaires. L’opérateur, le client et les coûts indirects du noyau ne sont pas inclus dans le total agents.

Les nœuds partagent le noyau. La journalisation diffère entre agents, l’ordre est fixe et la charge crée un processus à chaque requête. La comparaison porte sur ces configurations. Alterner les phases sur un hôte dédié et ajouter une route sans sous-processus avant toute extrapolation.

Le [tableau Grafana](../../monitoring/grafana-e3.json) est importable via Dashboards → Import avec la source Prometheus du groupe. Il présente CPU et mémoire par pod sur une période longue. La campagne utilise directement le kubelet, sans installer la pile Grafana dans le cluster jetable. Vérifier les labels job et metrics_path de cAdvisor si les panneaux restent vides.

## Portée des règles

La [sélection Kubernetes de Tetragon](https://tetragon.io/docs/concepts/tracing-policy/k8s-filtering/) cible demo et app=vuln-app. Falco vérifie le namespace et le préfixe du pod. Bash ne prouve pas une session interactive. Le shell sh normal est exclu. Une tâche d’administration en Bash peut donc déclencher un faux positif. Les chemins /tmp et du volume ServiceAccount peuvent aussi être légitimes. Une ouverture n’établit pas le contenu lu. Les [conditions Falco](https://falco.org/docs/concepts/rules/conditions/) ciblent ici des opérations réussies, tandis que les hooks Tetragon observent les contrôles du noyau.

L’[action Override](https://tetragon.io/docs/concepts/enforcement/) est activée uniquement sur un pod marqué e3-blocage=oui, pour le fichier fictif et /etc/shadow. Les [politiques réseau Kubernetes](https://kubernetes.io/docs/concepts/services-networking/network-policies/) sont additives. Une autre politique autorisant du trafic peut limiter l’isolement. Les deux remédiations sont déclenchées explicitement dans le laboratoire. Aucune mise en quarantaine automatique de l’application du groupe n’est activée.
