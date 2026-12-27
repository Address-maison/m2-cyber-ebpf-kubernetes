# Procédure de vérification

## Recalcul sans Kubernetes

Depuis la racine du dépôt, avec Python 3.10 ou plus récent et sa bibliothèque standard.

```bash
cd remediation/e3
python3 -B verifier.py preuves
python3 -B -m unittest -q test_remediation.py
```

Le premier programme relit les événements, les témoins, l’ordre des opérations, les empreintes et les UID. Les 13 tests contrôlent notamment le rejet des événements périmés, des autres pods et des preuves altérées. Le test du webhook utilise un port temporaire sur 127.0.0.1.

## Préparer le laboratoire local

Les commandes suivantes se lancent depuis `remediation/e3` dans le même terminal Bash. Environnement utilisé le 27 décembre 2026 sous Ubuntu WSL2, noyau 6.6.87.2, kind 0.27.0, Kubernetes 1.32.2, kubectl 1.30.2 et Tetragon 1.8.0. Le contexte est fixé à `kind-securite-ebpf`. Il faut un nœud avec l’image locale `vuln-app:0.1`, la sonde Tetragon dans kube-system et un contrôleur de politiques réseau actif. Le manifeste lance uniquement le serveur de test intégré. Les pods sont non privilégiés, sans jeton de compte de service et sans volume de l’hôte.

Ne pas installer sur un cluster partagé. Utiliser une instance dédiée où le namespace `e3-remediation` n’existe pas. Le script local utilise les droits du contexte kubectl. Les droits nécessaires couvrent les ressources de ce namespace et la lecture du flux de l’agent. Aucune attribution de droits au niveau du cluster n’est ajoutée par les manifestes.

```bash
set -euo pipefail
test "$(kubectl config current-context)" = kind-securite-ebpf
test -z "$(kubectl get ns e3-remediation --ignore-not-found -o name)"
kubectl create -f espace.yaml
uid=$(kubectl get ns e3-remediation -o jsonpath='{.metadata.uid}')
kubectl create -f laboratoire.yaml -f quarantaine.yaml
kubectl -n e3-remediation rollout status deploy/e3-cible --timeout=90s
kubectl -n e3-remediation wait --for=condition=Ready pod/e3-temoin --timeout=90s
kubectl create -f observation.yaml
noeud=$(kubectl -n e3-remediation get pod -l app=e3-cible -o jsonpath='{.items[0].spec.nodeName}')
agent=$(kubectl -n kube-system get pod -l app.kubernetes.io/name=tetragon \
  --field-selector "spec.nodeName=$noeud" -o jsonpath='{.items[0].metadata.name}')
kubectl -n kube-system exec "$agent" -c tetragon -- tetra tracingpolicy list
```

Attendre l’état `enabled` en mode `monitor_only` pour `e3-ecriture`. Les programmes refusent de poursuivre si la sonde n’est pas chargée. Les dossiers de sortie doivent être neufs. Laisser les preuves publiées intactes.

## Exécuter les contrôles fonctionnels

Chaque invocation ouvre le flux de Tetragon puis déclenche le témoin. Les niveaux 3 et 4 modifient uniquement le déploiement jetable. Le niveau 3 restaure le trafic après son test. Le niveau 4 remplace réellement le pod de test, dont le volume temporaire disparaît.

```bash
d=".essais/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p .essais
mkdir "$d"
python3 -B reagir.py --essai --niveau 1 "$d/alerte-seule"
kubectl create -f blocage.yaml
kubectl -n kube-system exec "$agent" -c tetragon -- tetra tracingpolicy list
```

Attendre que `e3-blocage` soit en mode `enforce`. Le blocage reste actif indépendamment du programme Python. Le manifeste optionnel `override-optionnel.yaml` ne fait pas partie de cette procédure. Il est conservé pour documenter l’essai non pris en charge par le noyau local.

```bash
python3 -B reagir.py --essai --niveau 1 "$d/n1"
python3 -B reagir.py --essai --niveau 2 "$d/n2"
kubectl delete -f blocage.yaml
python3 -B reagir.py --essai --niveau 3 "$d/n3"
python3 -B reagir.py --essai --niveau 4 "$d/n4"
python3 -B mesurer_r6.py "$d/r6.json"
python3 -B verifier.py "$d"
```

Lors du relevé initial, le second essai N1 sans blocage est intervenu après le lot R6. La procédure ci-dessus réduit la durée d’activation de la règle de blocage en la retirant après N2. Chaque série conserve ses propres modes dans `contexte.json`.

## Écouter une alerte sans générateur

Sans `--essai`, le programme attend jusqu’à cinq minutes le prochain événement éligible. Le niveau par défaut se limite au journal. Le mode continu de Tetragon reste indépendant du programme. Exemple d’écoute locale après l’installation de la politique d’observation.

```bash
python3 -B reagir.py --niveau 1 ".essais/veille-$(date -u +%s)"
```

Pour une notification externe autorisée, le mode N1 accepte en plus `--slack` et lit la variable d’environnement `E3_SLACK_WEBHOOK`. La fournir par un gestionnaire de secrets, sans la saisir dans une commande enregistrée. La réception dans un espace Slack réel reste à vérifier. Le mode `--essai` interdit l’envoi externe.

En mode d’écoute, N3 maintient la quarantaine jusqu’à intervention explicite. Pour libérer uniquement la cible du laboratoire avec le script local, vérifier d’abord son UID dans le journal puis utiliser le contrôle d’identité ci-dessous dans le même contexte.

```bash
python3 -B -c 'import json,sys,moteur as m; m.etiqueter(json.load(open(sys.argv[1]))["identite"], False)' "$d/n3/contexte.json"
```

Cette commande concerne uniquement une quarantaine encore active. Remplacer le chemin par celui du dossier de la session d’écoute correspondante. La commande est inutile après un essai réussi avec `--essai`.

## Nettoyage du laboratoire

Les instructions suivantes supposent le même terminal et le même namespace jetable, sans ressource ajoutée par un tiers. Vérifier les objets avant de retirer cet espace. Ne jamais supprimer `demo` ni `kube-system`.

```bash
test "$(kubectl config current-context)" = kind-securite-ebpf
test -n "$uid"
test "$(kubectl get namespace e3-remediation -o jsonpath='{.metadata.uid}')" = "$uid"
kubectl -n e3-remediation get all
kubectl delete -f blocage.yaml -f observation.yaml -f quarantaine.yaml -f laboratoire.yaml --ignore-not-found
printf '{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"%s"}}' "$uid" | \
  kubectl delete --raw=/api/v1/namespaces/e3-remediation -f - > /dev/null
kubectl wait --for=delete namespace/e3-remediation --timeout=90s
kubectl -n kube-system get ds tetragon
kubectl -n demo get pod
```
