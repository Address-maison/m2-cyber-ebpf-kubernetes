# Scénario 6 — Modification réversible d’un fichier de configuration

- **Responsable** — Habib (E3)
- **Relectrice prévue** — Binta (E2)
- **Référence MITRE ATT&CK** — [T1565.001, Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/), par analogie avec l’altération de données stockées sous Linux. MITRE ne classe pas cette sous-technique dans la plateforme Containers.
- **Cible** — conteneur du déploiement `vuln-app`, namespace `demo`, image d’Astou `vuln-app:0.1`.

## Objectif

Montrer la différence entre le lancement d’un programme d’écriture et la preuve d’un changement de contenu. J’ai choisi de modifier une configuration parmi les deux options du scénario. L’essai utilise un fichier fictif `application.conf` créé dans un répertoire temporaire unique. Il laisse intacts le code Flask, les binaires et la configuration système.

## Commandes exécutées

Depuis la racine du dépôt, suivre le [guide du lab](securite-conteneurs-ebpf/README.md) pour préparer le pod de bruit. Dans le premier terminal, lire le flux Tetragon du nœud qui héberge la cible. La variable `agent` contient le nom de pod précédé de `pod/`.

```bash
kubectl -n kube-system exec -c tetragon "$agent" -- tetra getevents -o compact --color never --timestamps --namespace demo
```

Dans un second terminal relié au même cluster :

```bash
kubectl -n demo exec "$target" -- ls /app/app.py
kubectl -n demo exec bruit-e3 -- /bin/event-generator run '^helper\.ExecLs$'
bash docs/scenarios/securite-conteneurs-ebpf/config-s6.sh
```

Le [script exécuté](securite-conteneurs-ebpf/config-s6.sh) utilise `mktemp` pour créer son répertoire. Il écrit successivement `couleur=bleu`, `couleur=vert`, puis `couleur=bleu` avec `tee`. Après chaque écriture, `sha256sum` et `cat` vérifient le fichier. Le script contrôle les empreintes, retire le témoin et vérifie que son répertoire a disparu. Le générateur Falco est limité à l’action bénigne [helper.ExecLs](https://github.com/falcosecurity/event-generator/blob/v0.13.0/events/helper/exec_ls.go) dans un pod distinct.

## Appels système attendus

- `execve` à chaque lancement de programme externe.
- `mkdir` ou `mkdirat` pour le répertoire temporaire.
- `openat`, `write` et `close` pour l’écriture. `read` intervient aussi lors des vérifications.
- `unlink` ou `unlinkat` puis `rmdir` pour le nettoyage, selon l’implémentation.

Cette liste décrit les appels plausibles. La sortie compacte de Tetragon utilisée ici fournit des événements de processus. Elle ne confirme pas directement chaque appel d’entrée-sortie.

## Résultat attendu

Le contenu modifié doit avoir une empreinte différente de l’original. La restauration doit retrouver exactement la première empreinte. Tetragon doit montrer les programmes de la cible et permettre de distinguer le bruit du pod `bruit-e3`.

## Résultat observé

Le 23 décembre 2026 à 22 h 47 UTC, la cible était `demo/vuln-app-77bd59b77d-jgvqt`. Le fichier se trouvait sous `/tmp/e3-s6.KwM6ux8C/`.

| Étape | Valeur relue | Début de l’empreinte SHA-256 |
|---|---|---|
| Création | couleur=bleu | 1768594d0d0c |
| Modification | couleur=vert | 12d8383ea5c9 |
| Restauration | couleur=bleu | 1768594d0d0c |

Le [journal applicatif](preuves/s6-contenu.txt) contient les empreintes complètes et confirme le nettoyage. La [capture Tetragon](preuves/s6-events.txt) montre trois lancements de `tee`, trois de `sha256sum`, trois de `cat` et le retrait du témoin. Le processus `/bin/ls` du [générateur de bruit](preuves/s6-bruit.txt) appartient au pod `bruit-e3`. Le serveur Flask a répondu HTTP 200 après l’essai.

**Conclusion.** La comparaison des contenus et des empreintes démontre le changement et sa restauration. Les événements Tetragon relient les programmes au chemin et au pod. Aucune règle personnalisée de détection ou de blocage n’a été installée.
