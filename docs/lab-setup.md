# Mise en place du lab

## 1. Environnement
- Machine : HP EliteBook, Windows + WSL2
- Ubuntu : Ubuntu 22.04.5 LTS (jammy)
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
| 2026-11-20 | Clone du dépôt | git clone ... | Connecté en root au départ : refait sous l'utilisateur astou |
| 2026-11-20 | Authentification GitHub | gh auth login | Erreur de droits sur ~/.config/gh : corrigé avec chown |
| 2026-11-20 | Premier commit | git commit | Identité Git non configurée : git config --global user.name/email |
| 2026-11-20 | Installation des outils | infra/install-tools.sh | Collage d'une commande coupée : refait en deux étapes |
## 4. Versions des outils
- Docker : 28.2.2
- kubectl : v1.37.2
- kind : v0.33.0
- Helm : v3.22.1
- Tetragon : 1.8.0 (chart Helm tetragon-1.8.0)
| 2026-11-20 | Création du cluster kind | kind create cluster --name ebpf-lab --config infra/kind-config.yaml | 1 control-plane + 1 worker (RAM limitée) |
| 2026-11-20 | Appli cible | kubectl create deployment web --image=nginx -n demo | nginx provisoire, à remplacer par l'appli vulnérable choisie avec E2 |
