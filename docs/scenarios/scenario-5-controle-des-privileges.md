# Scénario 5 — Risque d’évasion du conteneur

- **Responsabilité** — E3
- **Relecture prévue** — E1
- **Référence MITRE ATT&CK** — [T1611, Escape to Host](https://attack.mitre.org/techniques/T1611/), objectif de menace associé à l’étude.
- **Périmètre** — contrôle à l’admission, puis simulation d’un échec dans un pod non privilégié du laboratoire Kubernetes.

## Objectif

Distinguer un refus avant le démarrage d’un pod d’un refus de permission pendant son exécution. Le premier essai utilise le namespace `controle-s5`. Le second utilise un autre namespace temporaire, `simulation-s5`, et des objets fictifs. L’application de démonstration reste dans `demo`.

**Résultat du 23 décembre 2026 à 23 h 04 UTC.** Le témoin conforme a été accepté en simulation, les quatre demandes non conformes ont été refusées et aucun pod témoin n’a été créé. L’exercice évalue l’admission Kubernetes. Aucune tentative d’évasion à l’exécution n’a été réalisée.

## 1. Contrôle avant démarrage

Le test s’exécute depuis la racine du dépôt après la [préparation du laboratoire](securite-conteneurs-ebpf/README.md).

```bash
python3 -u docs/scenarios/securite-conteneurs-ebpf/controle-s5.py
```

Le [script Python](securite-conteneurs-ebpf/controle-s5.py) vérifie le contexte `kind-securite-ebpf` et la réplique `vuln-app:0.1`. Il applique le profil [Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/) en mode enforce au namespace de contrôle uniquement. Les cinq requêtes utilisent le [mode dry-run du serveur](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run). Les témoins utilisent une image fictive sans commande, aucun point de montage et une barrière de planification.

### Les quatre contrôles et leurs limites

Le [journal du serveur et du script](preuves/s5-admission.txt) présente d’abord un témoin conforme accepté. Les quatre cas suivants doivent chacun recevoir un refus `Forbidden` mentionnant le profil `restricted:v1.32` et le motif attendu. Une erreur de droits ou de connexion ne suffit pas pour réussir le test.

| Point demandé | Contrôle d’admission réalisé | Décision observée | Ce qui reste non testé |
|---|---|---|---|
| Pod privilégié | Demande non conforme au profil | Refus du mode privilégié et de l’absence de restriction explicite de l’élévation de privilèges | Démarrage d’un pod privilégié. Les deux motifs ne sont pas isolés. |
| `mount` | Déclaration d’un volume hôte de type répertoire sur un chemin fictif | Refus du type de volume `hostPath` | Appel système de montage depuis un conteneur |
| `nsenter` | Demande de partage de l’espace des processus de l’hôte | Refus du partage `hostPID` | Exécution de l’outil ou changement d’espace de noms |
| Socket Docker | Déclaration d’un volume hôte de type socket sur un chemin fictif | Refus du type de volume `hostPath` | Présence ou accessibilité du vrai socket et connexion au moteur Docker |

Le répertoire et le socket ont déclenché la même interdiction de volume hôte. Le serveur a examiné les déclarations sans consulter les chemins. Ces deux refus ne démontrent donc aucune protection spécifique à Docker.

### Appels système attendus et preuve collectée

Le scénario théorique concerne notamment `mount`, `setns` et `connect`. Ici, aucun processus témoin ne démarre. On attend donc zéro appel système de ces témoins. Les décisions du serveur d’API constituent la preuve disponible. Aucune alerte d’exécution Tetragon ou Falco n’est revendiquée.

### Vérification de la cible et nettoyage

Le pod `demo/vuln-app-77bd59b77d-jgvqt` ne demande ni le mode privilégié ni le partage des processus de l’hôte. Sa spécification ne déclare aucun volume `hostPath` ni point de montage nommé `docker.sock`. Cette lecture du manifeste ne détermine pas tous les accès possibles à l’exécution.

Après les cinq demandes, le script a vérifié que la liste des pods témoins était vide. Il a supprimé `controle-s5` puis vérifié que le même pod cible était prêt et que sa spécification était inchangée. Les décisions observées s’appliquent au namespace temporaire. Elles ne démontrent pas que `demo` applique ce profil.

## 2. Simulation d’une tentative qui échoue dans un pod

Le 24 décembre 2026, le second essai a utilisé un [pod temporaire non privilégié](securite-conteneurs-ebpf/pod-simulation-s5.yaml) dans le namespace `simulation-s5`. Il utilise Python dans l’image locale de l’application, sans démarrer le service Flask. Le processus s’exécute sous l’UID 10001, sans capacité Linux supplémentaire, sans jeton de compte de service et sans volume de l’hôte. Le programme utilise un volume temporaire en mémoire.

### Reproduction dans le laboratoire

Depuis la racine du dépôt, avec le contexte `kind-securite-ebpf`, Tetragon actif et l’image `vuln-app:0.1` déjà chargée sur le worker, lancer la commande suivante.

```bash
bash docs/scenarios/securite-conteneurs-ebpf/lancer-simulation-s5.sh
```

Le [lanceur](securite-conteneurs-ebpf/lancer-simulation-s5.sh) s’arrête si le namespace existe déjà. Il crée son propre namespace, lance la capture sur le même nœud que le pod, exécute le [simulateur](securite-conteneurs-ebpf/simulation-s5.py) puis supprime les ressources de test. Chaque cas est un processus Python distinct.

### Ce qui a réellement échoué

Les refus sont provoqués par les permissions des objets de test. Les deux fichiers qui représentent des commandes contiennent seulement du texte. Le socket Unix appartient au simulateur et ne parle aucun protocole Docker.

| Cas | Opération effectuée dans le pod | Résultat attendu et observé |
|---|---|---|
| Témoin | Lecture d’un fichier ordinaire | Lecture autorisée |
| Privilèges simulés | Nouvelle lecture d’un témoin après retrait de ses droits | Refus de lecture, EACCES |
| mount fictif | Tentative de lancement du fichier texte non exécutable `mount-fictif.txt` | Refus d’exécution, EACCES |
| nsenter fictif | Tentative de lancement du fichier texte non exécutable `nsenter-fictif.txt` | Refus d’exécution, EACCES |
| Socket fictif | Connexion au socket privé avant et après retrait de ses droits | Première connexion autorisée, seconde refusée avec EACCES |

### Comment interpréter la capture

Le [journal de la simulation](preuves/s5-simulation.txt) regroupe deux essais du 24 décembre à 12 h 30 et 12 h 32 UTC. Chaque essai a donné les quatre refus attendus. La lecture témoin et la première connexion au socket ont réussi à chaque fois. Le namespace a été supprimé après chaque essai.

Pour rapprocher les deux sources, repérer le même nom de cas et comparer les heures UTC. Au deuxième essai, Tetragon enregistre le lancement du processus Python portant l’argument `socket-fictif` à 12 h 32 min 17,254 s. Le programme confirme la connexion autorisée puis le refus à 12 h 32 min 17,364 s.

- **Python** relève les erreurs de permission du système et vérifie que chaque refus porte le numéro 13, `EACCES`. Le processus principal réussit si les résultats sont conformes aux attentes.
- **Tetragon** montre le programme principal et ses cinq sous-processus. Le filtre conserve les lignes contenant le chemin du simulateur. Les noms `mount-fictif` et `nsenter-fictif` sont des arguments de Python. La capture des processus ne suffit pas à prouver les refus de permission.

Pour cette simulation, les appels attendus concernent la lecture d’un fichier, la tentative d’exécution d’un texte et une connexion Unix locale. Aucune commande réelle `mount` ou `nsenter` n’a été lancée. Le simulateur n’a jamais contacté le socket Docker. Ces observations illustrent un échec contrôlé à l’intérieur du pod. Elles ne démontrent ni une évasion ni le blocage d’une véritable tentative par Tetragon.
