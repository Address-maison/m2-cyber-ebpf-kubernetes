# Guide de vérification et de reprise

Toutes les commandes partent du dossier `remediation/e3`, dans Bash sous Ubuntu. La consultation des preuves et les tests Go fonctionnent sans cluster.

## 1. Contrôler le rendu déjà fourni

```bash
go version
go vet ./...
go test -count=1 -v ./...
go build -trimpath -o e3 .
./e3 -mode verifier preuves
(cd preuves/n4 && sha256sum -c incident.sha256)
```

Le vérificateur doit afficher 5, 3, 4, 5 et 3 contrôles pour N1, N2, N3, N4 et R6. Le répertoire `preuves/veille` documente séparément une quarantaine avec déclencheur externe au contrôleur. Les 55 sous-tests locaux sont répartis en sept familles. Les tests qui modifient une preuve utilisent une copie en mémoire ou un dossier temporaire.

## 2. Préparer un nouveau laboratoire isolé

La reproduction active utilise Docker, kind, kubectl, Go 1.22 ou ultérieur et un cluster local déjà équipé de Tetragon avec les ressources TracingPolicyNamespaced et d’un plugin qui applique les NetworkPolicy. Les essais ont utilisé Ubuntu WSL2 x86-64, Go 1.25.14, Kubernetes 1.32.2 et Tetragon 1.8.0. Les droits requis couvrent les ressources de ce laboratoire, la lecture de l’agent et `kubectl exec` pour les événements et les témoins. Le compte du pod applicatif n’a aucun jeton monté.

```bash
kubectl config current-context
kind get clusters
kubectl get nodes
kubectl -n kube-system get ds tetragon
kubectl get ns e3-remediation --ignore-not-found
```

Le contexte doit être `kind-securite-ebpf` et pointer vers le cluster kind de test. Vérifier la correspondance avant le chargement de l’image. Le nom kind était `semaine3-e3` sur cette machine. Le script refuse un espace déjà présent. Arrêter la procédure en cas de divergence, sans réutiliser un espace partagé.

```bash
bash labo.sh image semaine3-e3
bash labo.sh installer
kubectl -n e3-remediation get pods
kubectl -n e3-remediation get networkpolicy
lot=$(mktemp -d .essais/lot.XXXXXX)
```

`labo.sh` mémorise l’UID de l’espace jetable. Les conteneurs utilisent la même image locale, un compte non privilégié et un répertoire temporaire en mémoire. Laisser les deux pods atteindre Ready et la politique d’observation finir son chargement. Chaque invocation exige un nouveau dossier de résultat. Conserver les acquisitions distribuées dans `preuves`.

## 3. Exécuter un seul essai à la fois

```bash
./e3 -mode n1 -essai "$lot/n1"
cat "$lot/n1/message.json"
kubectl -n e3-remediation exec deploy/e3-cible -- /service blocage
bash labo.sh bloquer
sleep 4
./e3 -mode n2 -essai "$lot/n2"
bash labo.sh observer
sleep 3
./e3 -mode n3 -essai "$lot/n3"
./e3 -mode n4 -essai "$lot/n4"
(cd "$lot/n4" && sha256sum -c incident.sha256)
./e3 -mode r6 -essai "$lot/r6"
./e3 -mode verifier "$lot"
```

1. **N1.** Une écriture du témoin puis de la cible permet de rattacher le signal à la cible. Un serveur HTTP local valide le JSON, puis fournit deux réponses d’échec. Lire `journal.jsonl` et `message.json`.
2. **N2.** Avant le blocage, les trois lectures renvoient 0. Une fois la politique chargée, seul le deuxième lecteur de la cible reçoit le signal 9. Les trois contrôles HTTP doivent réussir. En cas d’échec, retirer immédiatement la politique avec `bash labo.sh observer` avant de diagnostiquer. Arrêter le programme Go laisse le filtre noyau actif. La variante `override-optionnel.yaml` est exclue du parcours normal car l’agent local a signalé un helper indisponible.
3. **N3.** Vérifier les triplets entrée, sortie, boucle locale. Obtenir `200/200/200`, puis `expiration/expiration/200`, puis `200/200/200`. La temporisation HTTP vaut 1,2 seconde. Une politique déclarée mais sans effet doit faire échouer cette vérification. La levée est tentée même si le contrôle intermédiaire échoue.
4. **N4.** Ce test supprime réellement l’unique réplique jetable de la cible une fois sa preuve sauvegardée. Toute donnée de son volume temporaire disparaît. Contrôler `incident.json`, `incident.sha256`, les deux UID, l’identité de l’image et les trois réponses HTTP. Si le remplacement échoue, consulter le statut du Deployment et les événements. Ne pas répéter une suppression à l’aveugle.
5. **R6.** Cinq tours de cinq actions permettent de recalculer la détection et les faux positifs. Les 25 empreintes contrôlent les états successifs. Les horloges doivent être cohérentes entre la capture et le laboratoire.

## 4. Tester la veille et le retour arrière

```bash
bash veille.sh "$lot/veille"
kubectl -n e3-remediation get pods -L quarantaine
```

Le script lance `./e3 -mode n3` sans `-essai`, attend l’annonce d’écoute et provoque une écriture depuis un second processus. Il affiche le label, exécute `./e3 -mode liberer "$lot/veille"` et vérifie visuellement son absence dans la colonne QUARANTAINE. La libération exige la même identité que dans le dossier. Une deuxième demande doit être refusée. Si une interruption empêche la levée, vérifier le label et l’identité avant toute autre intervention. Si le dossier de veille est complet, relancer uniquement le mode `liberer`. À défaut, retirer le laboratoire dédié après conservation de ses preuves.

Sans `-essai`, chaque mode de veille attend un événement admissible pendant cinq minutes au maximum. N1 journalise par défaut. Le connecteur externe exige une activation explicite de `-slack` en veille N1 et un secret `E3_SLACK_WEBHOOK` injecté hors du dépôt. Le client interdit les redirections. Aucun secret ni envoi Slack réel ne fait partie du rendu. N3 conserve la quarantaine jusqu’à la levée et N4 entraîne une suppression réelle dans le laboratoire.

## 5. Retirer les ressources de test

```bash
bash labo.sh retirer
kubectl get ns e3-remediation --ignore-not-found -o name | wc -l
kubectl -n kube-system get ds tetragon
```

Vérifier que le namespace est bien celui du laboratoire et ne contient aucune ressource ajoutée par un tiers avant de le retirer. Le script vérifie son UID et son label, retire les objets créés puis exige l’absence des pods, déploiements et politiques avant d’envoyer la suppression avec une précondition d’UID. La commande de comptage doit renvoyer 0. Les fichiers d’acquisition restent sur la machine.

## Repères dans le code

| Élément | Rôle |
|---|---|
| `labo.sh`, `espace.yaml`, `laboratoire.yaml`, `Dockerfile` | Construction de l’image, installation et retrait du périmètre jetable |
| `cmd/temoin/main.go` | Serveur HTTP, lectures, modifications et contrôles de contenu |
| `observation.yaml`, `blocage.yaml`, `quarantaine.yaml` | Observation R6, signal noyau et politique réseau |
| `cluster.go`, `evenements.go` | Identité, état des politiques, réception et filtrage Tetragon |
| `main.go`, `reponse.go` | Choix du niveau, journal, alerte, isolement et remplacement |
| `verifier.go`, `main_test.go`, `cmd/temoin/main_test.go` | Relecture hors ligne, cas positifs et refus attendus |
