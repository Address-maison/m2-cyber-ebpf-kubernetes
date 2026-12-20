# Scénario 2 : lecture de fichiers sensibles

- **Responsable** : Binta (E2)
- **Relecteur** : Astou (E1)
- **Technique MITRE** : T1003.008 (/etc/passwd et /etc/shadow), T1552.001 (identifiants dans des fichiers), T1552.007 (Container API). Identifiants à vérifier sur attack.mitre.org, matrice Containers.
- **Cible** : pod `vuln-app`, namespace `demo`

## Objectif
Un attaquant qui a un shell dans le conteneur cherche des identifiants : le fichier des mots de passe locaux et le token du ServiceAccount, qui permet d'interroger l'API Kubernetes.

## Commandes exécutées
~~~bash
kubectl exec -it -n demo deploy/vuln-app -- /bin/bash
cat /etc/shadow
ls /var/run/secrets/kubernetes.io/serviceaccount/
cat /var/run/secrets/kubernetes.io/serviceaccount/token | head -c 20; echo
exit
~~~

## Appels système attendus
- `execve` : lancement de `cat`, `ls`, `head`.
- `openat` puis `read` sur `/etc/shadow` et sur le fichier `token`. Non visibles avec la configuration par défaut de Tetragon, qui ne remonte que les exécutions de processus.

## Résultat attendu (Tetragon)
Des événements `process` pour `cat /etc/shadow` et `cat .../serviceaccount/token`, avec le chemin en argument.

## Résultat observé
Capture complète : `preuves/s2-events.txt` (13 lignes).
- `/usr/bin/cat /etc/shadow` : le chemin sensible est visible, `exit 0` (lecture réussie).
- `/usr/bin/ls /var/run/secrets/kubernetes.io/serviceaccount/` : le dossier contient `ca.crt`, `namespace` et `token`.
- `/usr/bin/cat /var/run/secrets/kubernetes.io/serviceaccount/token` : lecture du token, `exit 0`.
- `/usr/bin/head "-c 20"` : l'argument est visible, le contenu du token ne l'est pas.

## Remarques
- `/etc/shadow` de cette image ne contient aucun hash (comptes verrouillés avec `*`) : la lecture est possible mais sans intérêt direct. Le signal reste l'accès au fichier.
- Le token du ServiceAccount est monté par défaut dans le pod et lisible par root : à signaler comme piste de durcissement (`automountServiceAccountToken: false` quand l'appli n'appelle pas l'API Kubernetes).
- Tetragon ne voit que l'exécution de `cat`, pas l'ouverture du fichier. Une lecture sans lancer de binaire passerait inaperçue : une TracingPolicy sur l'ouverture de fichiers (hook noyau) sera nécessaire (semaines 4-5).
- Faux positifs possibles : un processus légitime qui lit le token (appli qui appelle l'API Kubernetes). La règle devra viser des binaires ou des chemins précis.
- Le contenu du token n'est jamais copié dans les preuves.
