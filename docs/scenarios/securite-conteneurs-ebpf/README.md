# Sécurité des conteneurs Kubernetes avec eBPF

**Scénarios 5 et 6** — Contrôles d’isolation et intégrité des fichiers.

Les scénarios 5 et 6 prolongent les premiers scénarios de `feat/scenarios-attaque`. Le commit `477f74c` constitue le point de référence de la relecture. Les vérifications datent des 23 et 24 décembre 2026.

Les [fiches des scénarios](../) et les [preuves](../preuves/) suivent la numérotation commune. Le scénario 5 documente un contrôle préventif et une simulation de refus, sans tentative d’évasion réelle. Le scénario 6 vérifie la modification et la restauration d’un fichier témoin. Les deux libellés de l’application dans la preuve d’admission ont été anonymisés. Les décisions du serveur, les valeurs et les horodatages restent inchangés.

| Rôle d’E3 | Résultat et pièce à consulter | Suite prévue par le groupe |
|---|---|---|
| Relire les scénarios 3 et 4 | [Note de relecture](relecture-s3-s4.md) · S3 sans fiche et preuve vide, S4 relu avec des réserves | Compléter les pièces manquantes de S3 et examiner la réserve sur S4 |
| Préparer le scénario 5 | [Fiche et limites](../scenario-5-controle-des-privileges.md) · 4 refus à l’admission puis 4 erreurs de permission sur des objets fictifs dans un pod distinct | Relecture prévue par E1 |
| Préparer le scénario 6 | [Modification de configuration](../scenario-6-modification-configuration.md) · fichier témoin modifié, restauré puis supprimé | Relecture prévue par E2 |
| Installer les agents à des moments distincts | [Tetragon](../preuves/environnement-kubernetes-tetragon.txt), [Falco](../preuves/verification-falco.txt) et [retour à Tetragon](../preuves/retablissement-tetragon.txt) · deux agents prêts à chaque étape | Procédure de reproduction ci-dessous |

## 1. Configuration du laboratoire de référence

Le cluster local reproduit la [configuration kind](../../../infra/kind-config.yaml) et le [déploiement Flask](../../../infra/app/vuln-app.yaml) du projet. Le [journal d’installation](../../lab-setup.md) explique le choix d’un seul worker en plus du nœud de contrôle sous WSL2. La maquette initiale en prévoyait deux. Le laboratoire de reproduction porte le nom `securite-ebpf`. Les journaux conservent les noms du cluster et des nœuds relevés pendant les essais.

| Composant | Version ou observation sur le poste E3 |
|---|---|
| Ubuntu sous WSL2 | 22.04.5 LTS, noyau 6.6.87.2, fichier BTF lisible |
| Docker, kind, Helm | 27.3.1, 0.27.0, 3.17.3 |
| Kubernetes | Serveur 1.32.2, client kubectl 1.30.2. Pour une nouvelle installation, prendre un client 1.32.x afin d’éviter cet écart de deux versions mineures. |
| Cible | Image locale vuln-app:0.1, service interne ClusterIP sur le port 5000. La requête GET / a renvoyé 200 après S6. |
| Agents | Tetragon 1.8.0 puis Falco 0.45.2 (chart 9.2.2), puis retour à Tetragon |
| Bruit | falcosecurity/event-generator 0.13.0, seule action helper.ExecLs |

**Relecture de la cible.** Le [Dockerfile](../../../infra/vuln-app/Dockerfile) copie [l’application](../../../infra/vuln-app/app.py) sous /app. Le manifeste lance une seule réplique, sans mode privilégié demandé ni volume hostPath. La cible volontairement vulnérable reste dans le lab, sans exposition extérieure. La base de données évoquée dans le plan est absente de cette version du dépôt. Sa validation reste ouverte. Le test HTTP porte uniquement sur la page d’accueil.

## 2. Reproduire sur un cluster local neuf

Utiliser Bash sous Linux avec Docker, kind, kubectl, Helm et Python 3. Les commandes partent de la racine du dépôt. Les scripts sont réservés au contexte `kind-securite-ebpf`. Si ce cluster est déjà présent, reprendre à la section 3 avec son fichier de configuration.

```bash
uname -r
test -r /sys/kernel/btf/vmlinux && echo "BTF lisible"
docker version
kind version
helm version --short
kubectl version --client
export KUBECONFIG="$(mktemp -d)/securite-ebpf.kubeconfig"
kind create cluster --config infra/kind-config.yaml --name securite-ebpf --wait 180s
kubectl wait --for=condition=Ready nodes --all --timeout=240s
kubectl get nodes
docker build --label securite.ebpf=lab -t vuln-app:0.1 infra/vuln-app/
kind load docker-image vuln-app:0.1 --name securite-ebpf --nodes securite-ebpf-worker
kubectl create namespace demo
kubectl apply -f infra/app/vuln-app.yaml
kubectl rollout status -n demo deployment/vuln-app --timeout=150s
```

L’installation repose sur des archives Helm locales. Les équivalents ci-dessous sélectionnent les mêmes versions dans les dépôts Helm. Garder le fichier KUBECONFIG hors du dépôt.

```bash
helm repo add cilium https://helm.cilium.io/
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 12m
kubectl rollout status -n kube-system ds/tetragon --timeout=120s
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra status
```

## 3. Lancer les contrôles avec Tetragon

Dans les deux terminaux, conserver le fichier KUBECONFIG dédié si son contexte est déjà `kind-securite-ebpf`. Pour un cluster neuf créé à la section 2, les commandes ci-dessous permettent aussi de régénérer ce fichier.

```bash
if [ "$(kubectl config current-context 2>/dev/null)" != kind-securite-ebpf ]; then
  export KUBECONFIG="$(mktemp -d)/securite-ebpf.kubeconfig"
  kind get kubeconfig --name securite-ebpf > "$KUBECONFIG"
fi
kubectl config current-context
target=$(kubectl -n demo get pod -l app=vuln-app -o jsonpath='{.items[0].metadata.name}')
```

**Premier terminal.** Le premier test de S5 contrôle [les décisions d’admission](../preuves/s5-admission.txt) sans démarrer de conteneur témoin. Le second lance un pod non privilégié et collecte [les traces de la simulation](../preuves/s5-simulation.txt) avant de le retirer. Le pod de bruit est ensuite utilisé pour S6.

```bash
python3 -u docs/scenarios/securite-conteneurs-ebpf/controle-s5.py
bash docs/scenarios/securite-conteneurs-ebpf/lancer-simulation-s5.sh
kubectl create -f docs/scenarios/securite-conteneurs-ebpf/bruit.yaml
kubectl wait -n demo --for=condition=Ready pod/bruit-e3 --timeout=150s
kubectl exec -n demo bruit-e3 -- /bin/event-generator list '^helper\.ExecLs$'
worker=$(kubectl -n demo get pod "$target" -o jsonpath='{.spec.nodeName}')
agent=$(kubectl -n kube-system get pod --field-selector "spec.nodeName=$worker" -o name | grep -E '^pod/tetragon-[a-z0-9]{5}$')
kubectl -n kube-system exec -c tetragon "$agent" -- tetra getevents -o compact --color never --timestamps --namespace demo
```

**Second terminal.** Après avoir repris le contexte et la variable `target`, exécuter S6. La première commande donne un repère de lecture dans le flux.

```bash
kubectl -n demo exec "$target" -- ls /app/app.py
kubectl exec -n demo bruit-e3 -- /bin/event-generator run '^helper\.ExecLs$'
bash docs/scenarios/securite-conteneurs-ebpf/config-s6.sh
kubectl -n demo exec deploy/vuln-app -- python -c "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:5000/',timeout=3); print('GET /',r.status)"
```

Attendre l’événement `rmdir` dans le premier terminal avant d’arrêter le flux par Ctrl+C. Comparer les noms des pods dans [les événements Tetragon](../preuves/s6-events.txt) avec [le bruit généré](../preuves/s6-bruit.txt) et [les empreintes du fichier](../preuves/s6-contenu.txt). Les noms et les heures changent à chaque reproduction. La capture publiée conserve les 16 lignes de processus de la minute 22 h 47 UTC. Les codes couleur et les espaces de fin de ligne ont été retirés des journaux.

```bash
kubectl delete -f docs/scenarios/securite-conteneurs-ebpf/bruit.yaml --wait=true --timeout=100s
```

## 4. Vérifier Falco séparément, puis rétablir Tetragon

Utiliser le cluster local dédié, après la capture. À chaque désinstallation, attendre que la liste des pods de l’agent soit vide avant d’installer le suivant.

```bash
kubectl config current-context
helm uninstall tetragon -n kube-system --wait --timeout 180s
kubectl -n kube-system get pods -o name | grep '^pod/tetragon-'
```

```bash
helm install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace \
  --set driver.kind=modern_ebpf --set falcoctl.artifact.follow.enabled=false --wait --timeout 15m
kubectl rollout status -n falco ds/falco --timeout=150s
kubectl get ds,pods -n falco
for pod in $(kubectl -n falco get pod -o name); do
  kubectl logs -n falco "$pod" -c falco | grep -E "Falco version|Opening 'syscall' source|Enabled event sources"
done
```

Dans les [journaux des deux agents](../preuves/verification-falco.txt), Falco ouvre la source `syscall` avec la sonde modern BPF. Cette vérification porte sur la mise en service. Elle ne mesure pas un taux de détection. Le générateur de bruit de la section 3 s’exécute indépendamment de l’agent Falco.

```bash
helm uninstall falco -n falco --wait --timeout 180s
kubectl get pods -n falco -o name
```

```bash
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 12m
kubectl -n kube-system get ds tetragon
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra status
kubectl -n demo get pod,svc
```

[L’état final du laboratoire](../preuves/retablissement-tetragon.txt) montre deux agents Tetragon disponibles et une réplique de l’application prête.

## 5. Vérifier la configuration de supervision

La vérification compare la [version installée](../../monitoring-helm.txt) et les [paramètres de supervision](../../../monitoring/values.yaml) au rendu Helm local de la même version. Pour reproduire cette vérification sans installer la pile, examiner le flux suivant en local.

```bash
helm template monitoring prometheus-community/kube-prometheus-stack \
  --version 93.9.0 --namespace monitoring -f monitoring/values.yaml \
  | grep -E '^kind: (Prometheus|Alertmanager|Deployment|DaemonSet)$|^  name: .*grafana$|retention:|memory: (512Mi|800Mi)'
```

Le [contrôle local](../preuves/rendu-helm-prometheus-grafana.txt) a porté sur 94 objets rendus en mémoire. La rétention de Prometheus vaut deux jours et sa limite mémoire vaut 800 Mi. Grafana est limité à 512 Mi. Aucun objet Alertmanager ni DaemonSet node-exporter n’est déployé par ce rendu. Des objets PrometheusRule font encore référence à node-exporter. Aucune disponibilité de Grafana n’a été mesurée sur le poste E3.

## 6. Points à vérifier en équipe

- Vérifier les quatre refus à l’admission et l’absence de pod enregistré dans `controle-s5`. Pour le second essai, rapprocher les messages EACCES des processus Python et vérifier la suppression du namespace `simulation-s5`.
- Comparer la première et la dernière empreinte de S6, vérifier le changement intermédiaire et identifier le pod de bruit. Une reproduction indépendante reste à réaliser.
- La relecture de S3 reste ouverte. La validation croisée des scénarios 5 et 6 reste à confirmer.
