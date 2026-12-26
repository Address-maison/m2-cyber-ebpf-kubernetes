# Installation des outils du lab (Ubuntu 22.04, WSL2)
set -e

sudo apt update
sudo apt install -y ca-certificates curl jq

# Docker
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER

# kubectl
cd /tmp
KUBECTL_VERSION=$(curl -L -s https://dl.k8s.io/release/stable.txt)
curl -LO "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
rm kubectl

# kind
KIND_URL="https://github.com/kubernetes-sigs/kind/releases/latest/download/kind-linux-amd64"
curl -Lo ./kind "$KIND_URL"
chmod +x ./kind
sudo mv ./kind /usr/local/bin/kind

# Helm
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

echo "Termine. Ferme et rouvre le terminal pour activer le groupe docker."
