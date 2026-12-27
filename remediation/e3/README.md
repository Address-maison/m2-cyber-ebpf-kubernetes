# Remédiation en temps réel avec Tetragon

**Habib · E3 · Semaines 5 et 6 · 27 décembre 2026**

J’ai écrit un contrôleur en Go et des règles Tetragon pour tester quatre réponses dans un environnement Kubernetes jetable. Le programme traite au plus un incident par lancement. Le niveau est choisi avant l’écoute. Une alerte ne déclenche aucune escalade automatique vers la suppression.

[Rapport Word illustré](Rapport_E3_Remediation.docx) · [Procédure et retour arrière](PROCEDURE.md) · [Résultats bruts et journaux](preuves/)

## Semaine 5 — Règle R6 et faux positifs

J’ai adapté la [règle R6](https://github.com/Address-maison/m2-cyber-ebpf-kubernetes/blob/9b5017c1ccb72fc9ff070591031a314f726d9a6e/tetragon/policies/scenario-6-ecriture-configuration.yaml) dans [observation.yaml](observation.yaml). Elle surveille le chemin exact `/tmp/e3-s6.lab/application.conf` sur la seule cible autorisée. [Le filtre](evenements.go) exige un retour positif de `vfs_write` et vérifie aussi l’identité du conteneur. Le noyau du laboratoire est en x86-64. La compatibilité du type de retour `long` avec `ssize_t` doit être revue pour un autre noyau.

| Cas, répété cinq fois | Actions | Détections retenues |
|---|---:|---:|
| Initialiser la configuration | 5 | 5 |
| Lire le fichier sans l’écrire | 5 | 0 |
| Modifier la valeur | 5 | 5 |
| Écrire dans un journal du même répertoire | 5 | 0 |
| Restaurer la configuration | 5 | 5 |

Le [lot R6](preuves/r6/resultat.json) comprend 15 écritures détectées sur 15 et zéro alerte sur dix témoins. Le calcul dédoublonne les événements par action et vérifie les 25 empreintes du contenu. La fenêtre de rattachement couvre la durée de l’action avec une tolérance de 50 ms de chaque côté. Une maintenance autorisée qui réécrit le bon fichier déclenche aussi la règle. Ce petit échantillon ne mesure donc pas le risque de fausse alerte en production.

## Semaines 5 et 6 — Réponses et limites

| Niveau demandé | Action implémentée | Résultat et preuve |
|---|---|---|
| 1. Alerte | Journal JSONL et POST au format webhook Slack. | [Le récepteur local](preuves/n1/resultat.json) vérifie le [message](preuves/n1/message.json). Il répond 200 avec `ok`. Le client rejette un 503 et un 200 au contenu erroné. Aucun envoi externe. |
| 2. Blocage noyau | [Sigkill](blocage.yaml) sur le processus enfant `/lecteur` qui ouvre le fichier d’essai protégé. | [La cible](preuves/n2/resultat.json) renvoie 0/−9/0 et le témoin 0/0/0. Le service reste joignable. La [variante Override](override-optionnel.yaml) a été [refusée au chargement](preuves/override.txt) faute de `bpf_override_return` sur ce noyau. |
| 3. Quarantaine | Un événement validé déclenche l’ajout de `quarantaine=active` et sélectionne la [NetworkPolicy](quarantaine.yaml). | [Trois séries de requêtes HTTP](preuves/n3/journal.jsonl) vérifient les entrées, les sorties et la boucle locale. Les échanges entre pods expirent pendant l’isolement. Le service local reste à 200 et les communications reprennent après la levée. |
| 4. Conservation et remplacement | [L’incident](preuves/n4/incident.json) et [son empreinte](preuves/n4/incident.sha256) sont enregistrés et relus avant la demande de suppression conditionnée à l’UID. | [Le journal](preuves/n4/journal.jsonl) établit l’ordre des opérations. Le [nouveau pod](preuves/n4/resultat.json) a un UID et un conteneur différents, la même image et trois réponses HTTP 200. |

Les essais utilisent des lectures et écritures bénignes. N2 utilise un déclencheur distinct de R6. La validation croisée des scénarios du groupe et la mesure des délais restent distinctes de ces essais fonctionnels.

## Risque de coupure et choix du niveau

- **Noyau.** Tetragon applique le signal au moment où le filtre correspond. Le processus ciblé se termine. Un effet de l’appel système peut déjà avoir eu lieu. La règle reste active jusqu’à son retrait.
- **Espace utilisateur.** Le programme attend l’événement, vérifie la cible puis agit via l’API Kubernetes. Le réseau ou l’API peuvent retarder cette réaction. Si l’identité change, le contrôleur abandonne l’action.
- **Faux positif.** Une seule réplique peut devenir indisponible si on l’isole ou si on la supprime lors d’une mise à jour légitime. J’utilise l’alerte par défaut, un namespace dédié, un seul incident et un contrôle de disponibilité. La quarantaine peut être levée. La recréation ne récupère pas les données éphémères de l’ancien pod.

## Vérification hors cluster

Depuis `remediation/e3`, avec Go 1.22 ou ultérieur et la bibliothèque standard, exécuter les commandes suivantes.

```bash
go test -count=1 ./...
go vet ./...
go run . -mode verifier preuves
(cd preuves/n4 && sha256sum -c incident.sha256)
```

Le vérificateur relit les acquisitions et recalcule les contrôles. Il ne déclenche aucune action Kubernetes. Les [tests du contrôleur](main_test.go) et [du témoin](cmd/temoin/main_test.go) évaluent aussi les refus en utilisant des données locales. L’empreinte vérifie la cohérence du fichier conservé, sans authentifier son auteur.

## Références techniques

[Actions d’application de Tetragon](https://tetragon.io/docs/concepts/enforcement/) · [Politiques réseau de Kubernetes](https://kubernetes.io/docs/concepts/services-networking/network-policies/) · [Webhooks entrants Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
