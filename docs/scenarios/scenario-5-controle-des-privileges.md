# Scénario 5 — Risque d’évasion du conteneur

- **Responsable** — Habib (E3)
- **Relectrice prévue** — Astou (E1)
- **Référence MITRE ATT&CK** — [T1611, Escape to Host](https://attack.mitre.org/techniques/T1611/), objectif de menace associé à l’étude.
- **Périmètre** — contrôle défensif à l’admission dans le cluster local de semaine 3.

## Objectif

Vérifier si Kubernetes refuse une demande de pod privilégié avant le démarrage du conteneur. Le déploiement `demo/vuln-app` d’Astou est consulté en lecture seule. La simulation utilise un autre namespace, `controle-s5`, créé pour le test puis retiré. Aucun privilège supplémentaire n’est accordé à la cible.

## Commande exécutée

Depuis la racine du dépôt, après la [préparation du laboratoire](semaine3/README.md) :

```bash
python3 -u docs/scenarios/semaine3/controle-s5.py
```

Le [script](semaine3/controle-s5.py) vérifie le contexte puis lit le manifeste du déploiement dans l’API Kubernetes. Il applique le profil [Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/) en mode enforce au namespace de contrôle uniquement. Les deux requêtes passent par [le mode dry-run du serveur](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run). Une image fictive et une barrière de planification complètent les précautions du test.

## Appels système attendus et point d’observation

La demande est évaluée par le serveur d’API. Le résultat attendu est une décision d’admission. Aucun processus du pod témoin ne doit démarrer. Les appels `mount`, `setns` et les connexions à un socket local font partie du contexte de menace, mais ils ne sont ni provoqués ni mesurés ici. Aucun événement de ces types ne peut être attribué à un conteneur témoin qui n’a pas été créé.

## Résultat attendu et résultat observé

| Vérification | Attendu | Observé |
|---|---|---|
| Déploiement d’Astou | Lecture des attributs de sécurité | Aucun mode privilégié demandé et aucun volume hostPath déclaré |
| Témoin conforme | Acceptation en simulation | Accepté |
| Demande non conforme | Refus explicite par Pod Security | Forbidden. Le message cite le mode privilégié et l’exigence sur l’élévation de privilèges |
| Pods témoins enregistrés | Aucun | 0 |

La [sortie du test](preuves/s5-admission.txt) conserve les deux décisions et les motifs du refus. Le script distingue un rejet du profil de sécurité d’une erreur de connexion ou de droits. La demande rejetée présente deux motifs. Le test ne mesure pas leur effet séparément.

## Portée de la preuve

Cette simulation valide le contrôle d’admission du namespace temporaire. Elle ne permet pas de conclure que le namespace demo applique ce profil. Elle ne constitue ni une évasion du conteneur, ni une alerte d’exécution Tetragon ou Falco. Aucun accès au socket Docker, aucun montage et aucun changement d’espace de noms n’ont été réalisés.
