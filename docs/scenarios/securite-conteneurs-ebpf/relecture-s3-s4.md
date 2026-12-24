# Relecture des scénarios 3 et 4 de Binta

Habib (E3) — Relecture des preuves sur la branche `feat/scenarios-attaque` au commit `477f74c`

J’ai comparé les fiches disponibles aux captures du dépôt. Les constats ci-dessous concernent cette version et conservent les fichiers d’origine de Binta.

## Scénario 3 — Connexion sortante inattendue

**Relecture en attente.** Le [fichier de preuve](../preuves/s3-events.txt) est vide (0 octet) et la fiche du scénario 3 est absente. Je n’ai donc pu vérifier ni destination, ni processus initiateur, ni résultat. Aucun shell distant n’a été ouvert lors de cette relecture.

Pour terminer la relecture, il manque une fiche et une trace datée qui permettent de répondre à trois questions.

1. Quel pod de démonstration a émis le trafic et vers quel service de test autorisé dans le lab ?
2. La capture associe-t-elle le processus à une tentative de connexion, ou montre-t-elle seulement le lancement du programme ?
3. Qu’attendait-on et que démontre le journal du service destinataire ? Une connexion sortante seule ne démontre pas une prise de contrôle à distance.

La fiche devra distinguer la technique MITRE étudiée, les commandes de test inoffensives, les appels système attendus et les observations. Il n’y a pas de validation à attribuer à E3 pour l’instant.

## Scénario 4 — Transfert vers un répertoire temporaire

**Relecture effectuée avec réserves.** J’ai lu la [fiche de Binta](../scenario-4-telechargement-tmp.md) et les onze lignes de sa [capture Tetragon](../preuves/s4-events.txt). Le pod observé est `demo/vuln-app-6b9f568b7-nxwn7`.

| Lignes | Ce que montre la capture | Limite de la conclusion |
|---|---|---|
| 4–5 | Python reçoit en argument une URL et un chemin dans /tmp, puis se termine avec le code 0. | La capture ne contient ni le contenu téléchargé ni le détail des écritures. |
| 6–7 | Le changement de droits demandé par chmod se termine avec le code 0. | Le mode complet du fichier reste inconnu. |
| 8–9 | Le processus ls cible ce chemin et se termine avec le code 0. | Les lignes de sortie de ls ne figurent pas dans le journal Tetragon. |
| 10–11 | Les deux codes de sortie 2 sont associés à /bin/bash. | Aucun événement de processus distinct ne désigne le fichier comme programme exécuté. |

**Formulation proposée à Binta**

> La trace montre le lancement de Python pour le transfert, puis de chmod et de ls sur le même chemin. Les trois programmes se terminent avec le code 0. Les deux sorties de code 2 concernent Bash. Cette capture ne suffit pas pour conclure à l’exécution du fichier ni pour préciser les droits affichés par ls.

Le transfert d’un texte inoffensif rappelle [T1105, Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/). Le détournement de ressources [T1496, Resource Hijacking](https://attack.mitre.org/techniques/T1496/) appartient au scénario théorique. Les événements fournis ne l’établissent pas.

La relecture porte sur les preuves déjà recueillies par E2. Je n’ai pas rejoué le scénario 4. La [fiche 6](../scenario-6-modification-configuration.md) applique la même distinction entre processus observé et contenu vérifié, en joignant une seconde source de preuve.
