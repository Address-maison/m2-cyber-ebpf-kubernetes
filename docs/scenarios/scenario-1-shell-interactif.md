# Scénario 1 : shell interactif dans un conteneur

- **Responsable** : Binta (E2)
- **Relecteur** : Astou (E1)
- **Technique MITRE** : T1609 (Container Administration Command), T1059.004 (Unix Shell). Identifiants à vérifier sur attack.mitre.org, matrice Containers.
- **Cible** : pod `vuln-app`, namespace `demo`

## Objectif
Un attaquant (ou un administrateur imprudent) ouvre un shell interactif dans un conteneur en cours d'exécution pour explorer son environnement. C'est rare en production, donc révélateur.

## Commandes exécutées
~~~bash
kubectl exec -it -n demo deploy/vuln-app -- /bin/bash
id
hostname
ls /
exit
~~~

## Appels système attendus
- `execve` : lancement de `/bin/bash`, puis de chaque commande tapée (`id`, `hostname`, `ls`).
- `exit` / `exit_group` : fin de chaque processus.
- Entrées/sorties sur un pseudo-terminal (`read`, `write`, `ioctl`), non visibles dans les événements `process` de Tetragon.

## Résultat attendu (Tetragon)
Un événement `process` pour `/bin/bash` étiqueté `demo/vuln-app-...`, suivi d'un événement par commande lancée depuis ce shell, puis des événements `exit`.

## Résultat observé
Capture complète : `preuves/s1-events.txt` (11 lignes).
- `/proc/self/fd/7 init` : étape technique de `runc exec`, suivie de son `exit`.
- `/bin/bash` : le shell interactif.
- `/usr/bin/id`, `/usr/bin/hostname`, `/usr/bin/ls /` : les commandes tapées, chacune suivie d'un `exit 0`.
- `exit /bin/bash 0` : fin de la session.

Les événements sont étiquetés avec le nom du pod. Le processus s'exécute en root (`uid=0`).

## Remarques
- `/proc/self/fd/7 init` apparaît pour **toute** exécution via `kubectl exec`, même sans shell : il ne distingue pas un shell. La règle devra viser le binaire (`bash`, `sh`, ...).
- Un `kubectl exec` légitime (débogage par un administrateur) produit le même événement : prévoir des faux positifs et filtrer par namespace ou pod.
- Pour distinguer un shell lancé par `exec` d'un shell lancé par l'appli elle-même, il faudra regarder le processus parent (sortie JSON de `tetra`).
- Les événements `process` arrivent avec quelques secondes de décalage sur WSL2.
