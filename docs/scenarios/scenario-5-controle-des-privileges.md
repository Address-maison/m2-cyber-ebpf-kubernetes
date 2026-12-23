# Scénario 5 — Risque d’évasion du conteneur

- **Responsable** — Habib (E3)
- **Relectrice prévue** — Astou (E1)
- **Référence MITRE ATT&CK** — [T1611, Escape to Host](https://attack.mitre.org/techniques/T1611/), objectif de menace associé à l’étude.
- **Périmètre** — contrôle défensif à l’admission dans le cluster local de semaine 3.

## Objectif

Vérifier quatre demandes liées au risque d’évasion avant le démarrage d’un conteneur. J’ai lu la configuration du pod d’Astou dans `demo` puis testé séparément les décisions du serveur d’API dans un namespace temporaire, `controle-s5`.

**Résultat du 23 décembre 2026 à 23 h 04 UTC.** Le témoin conforme a été accepté en simulation, les quatre demandes non conformes ont été refusées et aucun pod témoin n’a été créé. L’exercice évalue l’admission Kubernetes. Aucune tentative d’évasion à l’exécution n’a été réalisée.

## Commande exécutée

Le test s’exécute depuis la racine du dépôt après la [préparation du laboratoire](semaine3/README.md).

```bash
python3 -u docs/scenarios/semaine3/controle-s5.py
```

Le [script Python](semaine3/controle-s5.py) vérifie le contexte `kind-semaine3-e3` et la réplique `vuln-app:0.1`. Il applique le profil [Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/) en mode enforce au namespace de contrôle uniquement. Les cinq requêtes utilisent le [mode dry-run du serveur](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run). Les témoins utilisent une image fictive sans commande, aucun point de montage et une barrière de planification.

## Les quatre contrôles et leurs limites

Le [journal du serveur et du script](preuves/s5-admission.txt) présente d’abord un témoin conforme accepté. Les quatre cas suivants doivent chacun recevoir un refus `Forbidden` mentionnant le profil `restricted:v1.32` et le motif attendu. Une erreur de droits ou de connexion ne suffit pas pour réussir le test.

| Point demandé | Contrôle d’admission réalisé | Décision observée | Ce qui reste non testé |
|---|---|---|---|
| Pod privilégié | Demande non conforme au profil | Refus du mode privilégié et de l’absence de restriction explicite de l’élévation de privilèges | Démarrage d’un pod privilégié. Les deux motifs ne sont pas isolés. |
| `mount` | Déclaration d’un volume hôte de type répertoire sur un chemin fictif | Refus du type de volume `hostPath` | Appel système de montage depuis un conteneur |
| `nsenter` | Demande de partage de l’espace des processus de l’hôte | Refus du partage `hostPID` | Exécution de l’outil ou changement d’espace de noms |
| Socket Docker | Déclaration d’un volume hôte de type socket sur un chemin fictif | Refus du type de volume `hostPath` | Présence ou accessibilité du vrai socket et connexion au moteur Docker |

Le répertoire et le socket ont déclenché la même interdiction de volume hôte. Le serveur a examiné les déclarations sans consulter les chemins. Ces deux refus ne démontrent donc aucune protection spécifique à Docker.

## Appels système attendus et preuve collectée

Le scénario théorique concerne notamment `mount`, `setns` et `connect`. Ici, aucun processus témoin ne démarre. On attend donc zéro appel système de ces témoins. Les décisions du serveur d’API constituent la preuve disponible. Aucune alerte d’exécution Tetragon ou Falco n’est revendiquée.

## Vérification de la cible et nettoyage

Le pod `demo/vuln-app-77bd59b77d-jgvqt` ne demande ni le mode privilégié ni le partage des processus de l’hôte. Sa spécification ne déclare aucun volume `hostPath` ni point de montage nommé `docker.sock`. Cette lecture du manifeste ne détermine pas tous les accès possibles à l’exécution.

Après les cinq demandes, le script a vérifié que la liste des pods témoins était vide. Il a supprimé `controle-s5` puis vérifié que le même pod cible était prêt et que sa spécification était inchangée. Les décisions observées s’appliquent au namespace temporaire. Elles ne démontrent pas que `demo` applique ce profil.
