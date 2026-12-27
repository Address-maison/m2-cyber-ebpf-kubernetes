# Détection des comportements dans les conteneurs

Mesures du 26 décembre 2026. Les règles R5 et R6 complètent les quatre politiques de référence de `feat/scenarios-attaque`, au commit `5bf8ed6`.

La numérotation suit celle des [scénarios](../scenarios/). Le scénario 5 porte sur les contrôles d’isolation et le scénario 6 sur l’intégrité d’un fichier témoin. Les politiques R5 et R6 collectent des événements en observation seule. Les actions de réponse relèvent du [volet remédiation](https://github.com/Address-maison/m2-cyber-ebpf-kubernetes/pull/6).

**Résultat.** Sur 33 actions contrôlées, Tetragon a signalé six lancements d’outils et neuf écritures sur la configuration. Les trois exécutions non interactives ont aussi déclenché R1. Le lot ne contient aucune évasion. Il mesure la détection d’indicateurs et le bruit, sans évaluer une capacité de blocage.

## Environnement et continuité des règles

- **Laboratoire.** La configuration de référence comprend le cluster kind, le déploiement Flask et l’image `vuln-app:0.1`. Les trois requêtes locales GET / ont reçu HTTP 200.
- **Règles R1 à R4.** La vérification porte sur le chargement des quatre politiques [Tetragon](../../tetragon/policies) et sur les huit fichiers JSON de référence. Les occurrences de `process_kprobe.policy_name` sont respectivement 3, 1, 1 et 1 pour R1 à R4. Une même règle apparaît dans plusieurs fichiers. Ces nombres ne donnent pas un taux de détection. Le fichier `r1-policy-match.txt` est vide, mais les captures JSON contiennent des correspondances.
- **Extension de la détection.** Le dispositif comprend les politiques [R5](../../tetragon/policies/scenario-5-isolation.yaml) et [R6](../../tetragon/policies/scenario-6-ecriture-configuration.yaml), un lot contrôlé et le calcul des résultats.

## Résultats par règle

Pour une série de 33 actions, Tetragon a émis 18 notifications. Une action compte une seule fois par règle, même si elle produit plusieurs événements. Les deux séries donnent les mêmes résultats.

| Règle et signal évalué | Tetragon | Faux positifs | Ajustement proposé |
|---|---:|---:|---|
| R1, shell interactif | ND | 3/33, soit 9,09 % | Vérifier le terminal associé et le parent avant de conclure à une session interactive. |
| R2, fichier sensible | ND | 0/33 | Documenter le résultat de l’ouverture. |
| R3, connexion sortante | ND | 0/33 | Conserver la destination et le contexte applicatif. |
| R4, programme temporaire | ND | 0/33 | Distinguer une tentative de lancement d’une exécution réussie. |
| R5, lancement de deux outils | 6/6 | 0/27 | Conserver un niveau informatif pour le seul lancement. |
| R6, opération sur application.conf | 9/9 | 0/24 | Vérifier le nombre d’octets, le chemin et la différence de contenu. |

**ND** signifie qu’aucun cas positif correspondant à ce scénario n’a été rejoué. Les 33 essais sont négatifs au regard de R1 à R4. Pour R1, chaque interpréteur a bien démarré, mais il n’y avait aucune session interactive. Les trois signaux deviennent donc des faux positifs pour l’objectif de détection d’une session interactive. Le lot est petit et répétitif. Les taux décrivent uniquement cette mesure.

### R5 — Indices liés à l’isolation

Le contrôle utilise le chemin réel des deux programmes dans le pod [temoin-regles-e3](../../tests/detection/temoin.yaml), sans privilèges, avec l’UID 10001, sans jeton de compte de service et sans volume de l’hôte. La commande se limite à la consultation de leur version. À chacun des trois passages, Tetragon a signalé les deux programmes. Il rapporte la cible de l’appel à `execve`. Python peut donc apparaître comme processus appelant.

**Si l’on qualifiait chaque lancement d’évasion, les six alertes seraient injustifiées** sur 33 actions bénignes, soit 18,18 %. Le taux de détection d’une évasion reste indéterminé. Les sondes complémentaires de montage, de changement d’espace de noms et de connexion au socket du moteur sont chargées, sans validation positive. Aucun accès au moteur Docker, aucune tentative d’évasion ni aucun essai de contournement. L’étude de robustesse est limitée aux témoins ordinaires, à la répétition du lot et aux contrôles de cohérence.

### R6 — Intégrité de la configuration

La règle R6 reprend le fichier temporaire du scénario 6 dans un pod dédié utilisant l’image de démonstration. Le pod témoin et Flask partagent le même nœud. Chaque passage crée un dossier temporaire unique, écrit bleu, puis vert, puis bleu, relit le contenu et calcule les empreintes SHA-256. Le fichier est supprimé à la fin de chaque passage.

- Tetragon suit `vfs_write` avec deux conditions sur le chemin. Les neuf retours valent 13 octets. L’agent 1.8.0 a produit un avertissement de typage sur `long` et `ssize_t`. La sonde a chargé et les neuf comptes ont été vérifiés dans ce laboratoire x86-64.
- Le nombre d’octets ne permet pas de déduire le contenu du fichier. La relecture confirme les valeurs écrites et la comparaison des empreintes confirme le retour au contenu initial.
- Les lectures de la configuration, les empreintes et les écritures d’un autre fichier dans le même dossier constituent des témoins. La règle vise le fichier de test, elle ne couvre pas toutes les configurations d’un cluster.

## Méthode et preuves

Trois passages de dix actions dans le pod témoin, puis trois requêtes HTTP locales dans le pod Flask. Chaque passage contient deux requêtes de version, une liste de fichier, un script non interactif, trois écritures du témoin, une lecture, une empreinte et une écriture dans un journal voisin. Le script rattache les événements au namespace, au pod et à l’intervalle de l’essai, avec une tolérance de 50 ms de chaque côté et des pauses de 300 ms. Une répétition d’alerte pour une même règle et une même action compte une seule fois. Le script refuse les intervalles ambigus, les chemins incohérents et les restaurations non vérifiées.

- [Contexte et sondes](preuves/detection-e3/environnement.json) et [33 actions horodatées](preuves/detection-e3/actions.jsonl)
- [Événements Tetragon](preuves/detection-e3/tetragon.jsonl)
- [Tableau des résultats](preuves/detection-e3/resultats.csv) et [procédure](../../tests/detection/README.md)
- [Seconde série de 33 actions](preuves/detection-e3/repetition/) et [second tableau](preuves/detection-e3/repetition/resultats.csv). Les deux tableaux sont identiques. Les fractions présentées ici décrivent une série.

Les journaux JSONL sont des extraits structurés du lot, limités aux champs nécessaires. Chaque ligne associe le programme, son parent quand il est disponible, le pod, l’image et l’heure UTC à un identifiant d’essai. Les compteurs cumulés de l’agent incluent des essais préparatoires et ne servent pas au calcul.

La validation croisée porte sur les trois faux positifs de R1 et sur la présence du pod témoin et de Flask sur le même nœud. Le [guide de reproduction](../../tests/detection/README.md) fonctionne avec Tetragon seul et comprend neuf tests hors cluster.

La [documentation des sélecteurs Tetragon](https://tetragon.io/docs/concepts/tracing-policy/selectors/) décrit les conditions de filtrage utilisées.
