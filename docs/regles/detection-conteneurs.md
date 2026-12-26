# Détection des comportements dans les conteneurs

Habib (E3), phase de détection, 26 décembre 2026. Base de comparaison de Binta, `feat/scenarios-attaque` au commit `5bf8ed6`. Les fichiers d’E1 et d’E2 restent inchangés.

**Résultat.** Sur 33 actions contrôlées, les deux moteurs ont signalé six lancements d’outils et neuf opérations sur la configuration. Les trois exécutions non interactives ont aussi déclenché R1. Le lot ne contient aucune évasion. Il mesure la détection d’indicateurs et le bruit, sans évaluer une capacité de blocage.

## Travail commun

- **Astou** a fourni le cluster kind, le déploiement Flask et l’image `vuln-app:0.1`. Les trois requêtes locales GET / ont reçu HTTP 200.
- **Binta** a déposé quatre politiques Tetragon dans [tetragon/policies](../../tetragon/policies). J’ai vérifié leur chargement et relu les huit fichiers JSON de sa branche. Les occurrences de `process_kprobe.policy_name` sont respectivement 3, 1, 1 et 1 pour R1 à R4. Une même règle apparaît dans plusieurs fichiers. Ces nombres ne donnent pas un taux de détection. Le fichier `r1-policy-match.txt` est vide, mais les captures JSON contiennent des correspondances.
- **Ma contribution** comprend les politiques [R5](../../tetragon/policies/scenario-5-isolation.yaml) et [R6](../../tetragon/policies/scenario-6-ecriture-configuration.yaml), les [règles Falco R5 et R6](../../falco/rules/detection-conteneurs.yaml), une [proposition Falco pour R1 à R4](../../falco/rules/comparaison-binta.yaml), un lot contrôlé et le calcul des résultats. Le commit de référence ne contient aucun fichier Falco.

## Résultats par règle

Le tableau donne les mêmes chiffres pour chaque moteur pris séparément. Chaque cellule correspond au nombre d’actions qui produisent au moins une alerte de cette règle. Les 18 notifications de Tetragon et les 18 de Falco concernent les mêmes 33 actions.

| Règle et signal évalué | Tetragon | Falco | Faux positifs par moteur | Ajustement proposé |
|---|---:|---:|---:|---|
| R1, shell interactif | ND | ND | 3/33, soit 9,09 % | Vérifier le terminal associé et le parent avant de conclure à une session interactive. |
| R2, fichier sensible | ND | ND | 0/33 | Documenter le résultat de l’ouverture. |
| R3, connexion sortante | ND | ND | 0/33 | Conserver la destination et le contexte applicatif. |
| R4, programme temporaire | ND | ND | 0/33 | Distinguer une tentative de lancement d’une exécution réussie. |
| R5, lancement de deux outils | 6/6 | 6/6 | 0/27 | Conserver un niveau informatif pour le seul lancement. |
| R6, opération sur application.conf | 9/9 | 9/9 | 0/24 | Vérifier le nombre d’octets, le chemin et la différence de contenu. |

**ND** signifie qu’aucun cas positif correspondant à ce scénario n’a été rejoué. Les 33 essais sont négatifs au regard de R1 à R4. Pour R1, chaque interpréteur a bien démarré, mais il n’y avait aucune session interactive. Les trois signaux deviennent donc des faux positifs pour l’objectif de Binta. Le lot est petit et répétitif. Les taux décrivent uniquement cette mesure.

### R5 — Indices liés à l’isolation

J’ai utilisé le vrai chemin des deux programmes dans le pod [temoin-regles-e3](../../tests/detection/temoin.yaml), sans privilèges, avec l’UID 10001, sans jeton de compte de service et sans volume de l’hôte. Je leur ai uniquement demandé leur version. Sur chacun des trois passages, les deux moteurs ont signalé les deux programmes. Tetragon rapporte la cible de l’appel à `execve` et Falco l’exécutable démarré. Le premier peut donc montrer Python comme processus appelant.

**Si l’on qualifiait chaque lancement d’évasion, les six alertes seraient injustifiées** sur 33 actions bénignes, soit 18,18 %. Le taux de détection d’une évasion reste indéterminé. Les sondes complémentaires de montage, de changement d’espace de noms et de connexion au socket du moteur sont chargées, sans validation positive. La règle de contexte privilégié de Falco n’a pas non plus de cas positif. Aucun accès au moteur Docker, aucune tentative d’évasion ni aucun essai de contournement. L’étude de robustesse est limitée aux témoins ordinaires, à la comparaison des sources et aux contrôles de cohérence.

### R6 — Intégrité de la configuration

J’ai repris le fichier temporaire de mon scénario 6 dans un pod dédié utilisant l’image d’Astou. Les programmes sont lancés sur le même nœud que Flask. Chaque passage crée un dossier temporaire unique, écrit bleu, puis vert, puis bleu, relit le contenu et calcule les empreintes SHA-256. Le fichier est supprimé à la fin de chaque passage.

- Tetragon suit `vfs_write` avec deux conditions sur le chemin. Les neuf retours valent 13 octets. L’agent 1.8.0 a produit un avertissement de typage sur `long` et `ssize_t`. La sonde a chargé et les neuf comptes ont été vérifiés dans ce laboratoire x86-64.
- Falco enregistre l’ouverture réussie en écriture. Une ouverture n’établit pas à elle seule une modification effective. La relecture et les empreintes apportent cette preuve.
- Les lectures de la configuration, les empreintes et les écritures d’un autre fichier dans le même dossier constituent des témoins. La règle vise le fichier de test, elle ne couvre pas toutes les configurations d’un cluster.

## Méthode et preuves

Trois passages de dix actions dans le pod témoin, puis trois requêtes HTTP locales dans le pod Flask. Chaque passage contient deux requêtes de version, une liste de fichier, un script non interactif, trois écritures du témoin, une lecture, une empreinte et une écriture dans un journal voisin. La comparaison rattache les événements au namespace, au pod et à l’intervalle de l’essai, avec une tolérance de 50 ms de chaque côté et des pauses de 300 ms. Une répétition d’alerte pour une même règle et une même action compte une seule fois. Le script refuse les intervalles ambigus, les chemins incohérents et les restaurations non vérifiées.

- [Contexte et sondes](preuves/detection-e3/environnement.json) et [33 actions horodatées](preuves/detection-e3/actions.jsonl)
- [Événements Tetragon](preuves/detection-e3/tetragon.jsonl) et [alertes Falco](preuves/detection-e3/falco.jsonl)
- [Calcul par moteur](preuves/detection-e3/resultats.csv) et [procédure](../../tests/detection/README.md)
- [Seconde série indépendante de 33 actions](preuves/detection-e3/repetition/) et [second tableau](preuves/detection-e3/repetition/resultats.csv). Les deux tableaux sont identiques. Les fractions présentées ici décrivent une série.

Les journaux JSONL sont des extraits structurés du lot, limités aux champs nécessaires. Chaque ligne associe le programme, son parent quand il est disponible, le pod, l’image et l’heure UTC à un identifiant d’essai. Les compteurs cumulés de l’agent incluent des essais préparatoires et ne servent pas au calcul.

Pour la relecture, Binta peut vérifier les trois faux positifs R1 et comparer les interprétations de R6. Astou peut vérifier que les deux agents ont observé le même nœud et que les ressources de test ont été retirées. Ces relectures restent à confirmer.

Les [sélecteurs Tetragon](https://tetragon.io/docs/concepts/tracing-policy/selectors/) et les [champs Falco](https://falco.org/docs/reference/rules/supported-fields/) expliquent les conditions utilisées. Les événements accessibles à Falco sont décrits dans sa [référence des événements](https://falco.org/docs/reference/rules/supported-events/).
