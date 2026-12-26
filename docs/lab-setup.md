# Mise en place du lab

## 1. Environnement
- Machine : HP EliteBook, Windows + WSL2
- Ubuntu : 22.04.5 LTS (jammy)
- Noyau : 6.18.40.1-microsoft-standard-WSL2 (BTF présent : /sys/kernel/btf/vmlinux)
- systemd : activé
- Configuration WSL2 (.wslconfig) : memory=6GB, processors=4, swap=4GB

## 2. Contraintes de ressources
- La RAM allouée à WSL2 est limitée à environ 6 Go (par défaut 5,5 Go).
- Conséquences : cluster kind réduit (1 control-plane + 1 worker), Prometheus/Grafana installés en dernier, un seul agent eBPF à la fois (Tetragon puis Falco).
- Impact sur le rapport : les benchmarks sont réalisés sur WSL2, donc moins précis qu'un serveur dédié. À mentionner dans la partie « Limites ».

## 3. Journal d'installation
| Date | Étape | Commande / résultat | Problème rencontré et solution |
|---|---|---|---|
| 2026-11-20 | Clone du dépôt | git clone | Connectée en root au départ : refait sous l'utilisateur astou |
| 2026-11-20 | Authentification GitHub | gh auth login | Erreur de droits sur ~/.config/gh : corrigé avec chown |
| 2026-11-20 | Premier commit | git commit | Identité Git non configurée : git config --global user.name et user.email |
| 2026-11-20 | Installation des outils | infra/install-tools.sh | Collage d'une commande coupée : refait en deux étapes |
| 2026-11-20 | Création du cluster kind | kind create cluster --name ebpf-lab --config infra/kind-config.yaml | 1 control-plane + 1 worker (RAM limitée), 2 nœuds Ready |
| 2026-11-20 | Installation de Tetragon | helm install tetragon cilium/tetragon -n kube-system | Test validé : le ls dans le pod test apparaît dans tetra getevents (noyau WSL2 compatible) |
| 2026-11-20 | Appli cible | kubectl create deployment web --image=nginx -n demo | nginx provisoire, à remplacer par l'appli vulnérable choisie avec E2. Tetragon voit /usr/bin/ls dans le pod web |
| 2026-11-24 | Prometheus et Grafana | helm install monitoring prometheus-community/kube-prometheus-stack -f monitoring/values.yaml | Version allégée (sans Alertmanager ni node-exporter). Grafana OOMKilled avec une limite de 250 Mi : relevée à 512 Mi via helm upgrade. Ne pas interrompre l'upgrade (context canceled) |
| 2026-11-24 | Appli vulnerable | docker build -t vuln-app:0.1 infra/vuln-app/ ; kind load docker-image vuln-app:0.1 --name ebpf-lab ; kubectl apply -f infra/app/vuln-app.yaml | Flask avec injection de commande volontaire (lab isole uniquement). kind load tres lent sur WSL2 : charger au moins le worker. Tetragon voit sh -c ping puis ping |

## 4. Versions des outils
- Docker : 28.2.2
- kubectl : v1.37.2
- kind : v0.33.0
- Helm : v3.22.1
- Tetragon : 1.8.0 (chart Helm tetragon-1.8.0)
- kube-prometheus-stack : chart 93.9.0 (operator v0.95.2)

## 5. Observations
- Les nœuds kind partagent le noyau de WSL2 : Tetragon voit aussi les processus de la machine hôte (ex. kubectl), étiquetés avec le nom du nœud.
- Bruit permanent : kube-proxy, kindnet et le kubelet lancent iptables/ip6tables en boucle. Les règles de détection devront filtrer par namespace/pod pour éviter les faux positifs.
- Le chemin des programmes dépend de l'image : /usr/bin/ls dans nginx (Debian), /bin/ls dans alpine. Les règles devront en tenir compte.

## 6. Consommation mémoire du lab complet (WSL2, 5,8 Gi alloués)
- Cluster kind (1 cp + 1 worker) + Tetragon + appli nginx + kube-prometheus-stack allégé : ~2,6 Gi utilisés, ~3,0 Gi disponibles, swap quasi inutilisé (6 Mi).

## 7. Mesure de référence (Tetragon au repos, 2026-11-24)
Source : Grafana, Explore (Prometheus), requêtes container_memory_working_set_bytes et rate(container_cpu_usage_seconds_total[5m]) sur le namespace kube-system.

| Pod | Mémoire | CPU |
|---|---|---|
| tetragon-t55c2 | ~128 Mo | ~0,007 cœur |
| tetragon-lxnvr (nœud worker) | ~392 Mo | ~0,010 cœur |
| tetragon-operator | ~32 Mo | ~0,0002 cœur |

- Total des deux agents : environ 520 Mo de mémoire (~9 % de la RAM de WSL2) pour environ 1 % d'un cœur chacun.
- Mesure ponctuelle, sur une machine chargée : à répéter au moins 5 fois pour les benchmarks (moyenne et écart-type).
