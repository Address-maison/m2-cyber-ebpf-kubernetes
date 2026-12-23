# Détection et remédiation en temps réel dans Kubernetes avec eBPF

Projet de groupe (3 étudiants) : détecter et bloquer des comportements malveillants dans un cluster Kubernetes avec eBPF (Tetragon, comparaison avec Falco), en mesurant l'impact sur les performances.

## État d'avancement
- [x] Lab : cluster kind, Tetragon, appli cible, Prometheus/Grafana
- [ ] Scénarios d'attaque (lab isolé uniquement)
- [x] Règles de détection et contrôles bénins sur la cible E3
- [x] Remédiation réversible en laboratoire (blocage et quarantaine)
- [x] Benchmarks et comparaison Tetragon / Falco sur WSL2
- [ ] Rapport et présentation

## Contribution de Habib, étudiant 3

Le [guide de reproduction E3](docs/e3/README.md) décrit les règles, les contrôles et les limites. Les [quinze séries](docs/e3/resultats/synthese.md) montrent une baisse de débit sur une charge qui crée un processus par requête. La [relecture du scénario 4](docs/scenarios/scenario-4-telechargement-tmp.md) distingue les événements observés des conclusions à confirmer.

## Prérequis
- Ubuntu 22.04 (testé sous WSL2) avec noyau Linux 5.10 ou plus et BTF :
  `uname -r` et `ls /sys/kernel/btf/vmlinux`
- Environ 6 Go de RAM disponibles pour la VM ou WSL2 (voir `docs/lab-setup.md`)
- Un compte GitHub avec accès à ce dépôt

## Reproduire le lab

1. Installer les outils (Docker, kubectl, kind, Helm), puis fermer et rouvrir le terminal :
   `bash infra/install-tools.sh`
2. Créer le cluster (1 control-plane + 1 worker) :
   `kind create cluster --name ebpf-lab --config infra/kind-config.yaml`
3. Installer Tetragon :
   `helm repo add cilium https://helm.cilium.io`
   `helm repo update`
   `helm install tetragon cilium/tetragon -n kube-system`
   Vérifier : `kubectl get pods -n kube-system | grep tetragon`
4. Déployer l'appli cible :
   `kubectl create namespace demo`
   `kubectl create deployment web --image=nginx --replicas=1 -n demo`
   `kubectl expose deployment web --port=80 -n demo`
   Puis l'appli vulnérable (lab isolé uniquement, ne jamais l'exposer) :
   `docker build -t vuln-app:0.1 infra/vuln-app/`
   `kind load docker-image vuln-app:0.1 --name ebpf-lab --nodes ebpf-lab-worker`
   `kubectl apply -f infra/app/vuln-app.yaml`
   Test : `kubectl port-forward -n demo svc/vuln-app 5000:5000`, puis `curl "http://localhost:5000/ping?host=127.0.0.1"`
5. Installer Prometheus et Grafana (version allégée), sans interrompre la commande (elle peut durer plusieurs minutes) :
   `helm repo add prometheus-community https://prometheus-community.github.io/helm-charts`
   `helm repo update`
   `helm install monitoring prometheus-community/kube-prometheus-stack -n monitoring --create-namespace -f monitoring/values.yaml --timeout 10m`

## Vérifier que ça marche

Terminal A : lire les événements de Tetragon sur le nœud du pod (remplacer par le nom du pod `tetragon-...` du nœud worker) :
`kubectl get pods -n kube-system -o wide | grep tetragon`
`kubectl exec -n kube-system -c tetragon <pod-tetragon> -- tetra getevents -o compact | grep "demo/web"`

Terminal B : générer un événement :
`kubectl exec -n demo deploy/web -- ls /`

On doit voir une ligne `process demo/web-... /usr/bin/ls /` dans le terminal A.

## Accéder à Grafana
`kubectl get secret -n monitoring monitoring-grafana -o jsonpath="{.data.admin-password}" | base64 -d; echo`
`kubectl port-forward -n monitoring svc/monitoring-grafana 3000:80`
Puis ouvrir http://localhost:3000 (utilisateur `admin`). Ne jamais commiter le mot de passe.

## Structure du dépôt
- `docs/` : journal d'installation (`lab-setup.md`), preuves, captures
- `infra/` : script d'installation, configuration kind, manifestes de l'appli cible
- `tetragon/` : configuration et règles Tetragon
- `monitoring/` : configuration Prometheus et Grafana

## Règles de travail
- Une branche par tâche, une pull request relue par un autre membre, pas de push direct sur `main`.
- Jamais de secret dans le dépôt (kubeconfig, mots de passe, clés).
- Les attaques simulées se font uniquement dans ce lab isolé.

## Limites connues
- Les benchmarks sur WSL2 sont moins précis qu'un serveur dédié.
- Les nœuds kind partagent le noyau de WSL2 : Tetragon voit aussi les processus de la machine hôte.
