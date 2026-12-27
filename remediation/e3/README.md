# Remédiation en temps réel avec Tetragon

**Habib, E3 · Semaines 5 et 6 · 27 décembre 2026**

J’ai mis en place quatre réponses dans le namespace temporaire `e3-remediation` et vérifié leur effet sur un service jetable. Les quatre niveaux sont des modes distincts. L’opérateur choisit le niveau avant le test. Le signal du noyau déclenche la réponse. Le programme traite au plus un incident par lancement.

[Rapport Word](Rapport_E3_Remediation.docx) · [Procédure](PROCEDURE.md) · [Journaux et preuves](preuves/)

## Semaine 5 — Écriture de configuration et faux positifs

J’ai repris la logique de la [règle R6](https://github.com/Address-maison/m2-cyber-ebpf-kubernetes/blob/9b5017c1ccb72fc9ff070591031a314f726d9a6e/tetragon/policies/scenario-6-ecriture-configuration.yaml) dans une [politique dédiée](observation.yaml). Elle surveille le retour de `vfs_write` sur un seul fichier, `/tmp/e3-s6.lab/application.conf`, dans un pod étiqueté pour le test. Le programme exige un retour positif. Le noyau a émis un avertissement de typage entre `ssize_t` et `long`. Les écritures de 13 octets ont été observées sur ce noyau x86-64.

| Opération sur cinq passages | Actions | Signalements |
|---|---:|---:|
| Initialisation du fichier | 5 | 5 |
| Changement de valeur | 5 | 5 |
| Restauration | 5 | 5 |
| Lecture seule | 5 | 0 |
| Écriture dans le journal voisin | 5 | 0 |

Le [lot de 25 actions](preuves/r6.json) donne 15/15 écritures détectées et 0/10 faux positifs sur les témoins. Les empreintes SHA-256 confirment les changements de contenu et les restaurations. J’ai dédoublonné les événements par action et vérifié le rattachement temporel. Un signal correspond ici à une écriture, même légitime. Une écriture n’établit aucune intention malveillante. Pour réduire le risque d’interrompre une maintenance, je recommande de garder l’alerte par défaut et de réserver les interventions aux ressources explicitement autorisées.

Les contrôles de détection R5 et R6 antérieurs figurent dans la [contribution de détection](https://github.com/Address-maison/m2-cyber-ebpf-kubernetes/pull/5). Les essais de contournement restent non réalisés. Aucun taux de contournement n’est déduit des tests de trafic normal.

## Semaine 6 — Quatre réponses testées

| Niveau | Déclencheur et résultat constaté | Preuve |
|---|---|---|
| 1 · Alerte | Une écriture produit un journal JSONL et un message au format Slack. Le récepteur HTTP local a confirmé le corps et répondu 200. Un second essai a utilisé uniquement la politique d’observation. Aucun message envoyé à Slack. | [Journal](preuves/n1/journal.jsonl), [message](preuves/n1/webhook-local.json), [observation seule](preuves/alerte-seule/contexte.json) |
| 2 · Blocage | Tetragon termine uniquement le processus de lecture ciblé avec `Sigkill`. Le processus enfant retourne −9. Les trois lectures de contrôle retournent 0. Le service reste prêt. | [Événement noyau](preuves/n2/evenement.json), [témoins](preuves/n2/controles.json) |
| 3 · Quarantaine | Après l’écriture, le script ajoute le label `quarantaine=active`. Les nouvelles requêtes entre les deux pods expirent dans les deux sens. La page locale reste à 200. Après retrait du label, les deux flux reviennent à 200. | [Tests avant, pendant et après](preuves/n3/journal.jsonl) |
| 4 · Preuve et remplacement | Après l’écriture, enregistrement de l’incident et de son empreinte, vérification, suppression conditionnée à l’UID, puis contrôle du nouveau pod. UID et conteneur différents, même image, service HTTP 200. | [Avant](preuves/n4/avant-suppression/incident.json), [ordre des actions](preuves/n4/journal.jsonl), [après](preuves/n4/remplacement.json) |

La politique de [blocage](blocage.yaml) cible le processus de test `/usr/bin/cat` et un chemin exact. Elle est indépendante du témoin R6. La [variante Override](override-optionnel.yaml) a été essayée séparément puis retirée. L’agent a [refusé son chargement](preuves/override.txt) car le noyau WSL2 ne fournit pas `bpf_override_return`. Le test démontre l’arrêt du processus par signal. Il ne garantit pas l’annulation de tout effet de l’appel système.

## Décisions de sécurité

- **Réaction synchrone.** Le noyau applique le signal dès que la [politique Tetragon](https://tetragon.io/docs/concepts/enforcement/) correspond. Une politique trop large peut arrêter des tâches légitimes. La règle de blocage reste active tant qu’elle est chargée, même après l’arrêt du programme Python.
- **Réaction asynchrone.** Le programme local reçoit l’événement avec `tetra getevents`, puis utilise l’API Kubernetes. Le pod peut continuer à fonctionner entre l’écriture et la réponse. Le programme ne revient pas sur les données déjà écrites.
- **Prévention de l’auto-déni de service.** Le contexte, le namespace, les labels, le propriétaire, le pod, l’UID, le conteneur et la fraîcheur de l’événement sont contrôlés. Le niveau 4 conserve un extrait de journal autorisé et refuse la suppression si la preuve est absente ou altérée. La requête de suppression est liée à l’UID observé. Une seule intervention par exécution limite les boucles de redémarrage.
- **Portée du réseau.** Une [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) dépend du contrôleur réseau. J’ai vérifié le trafic effectif entre les pods avec de nouvelles connexions. Les sessions préexistantes et les accès au nœud ne sont pas couverts par ce constat.
- **Notification.** Le [webhook entrant Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) est facultatif. Son URL reste hors des fichiers et des journaux. Le test utilise exclusivement la boucle locale.
- **Preuves.** Le condensat vérifie la cohérence du fichier avec le relevé conservé. Pour un déploiement réel, il faudrait également conserver les preuves dans un stockage externe protégé. Les horodatages des journaux servent à établir l’ordre des opérations.

## Périmètre individuel et relecture

Ces essais fonctionnels utilisent des actions bénignes. La validation croisée des scénarios, les mesures de latence et les campagnes de performance ne font pas partie des résultats revendiqués ici. Pour la relecture du [protocole de mesure](https://github.com/Address-maison/m2-cyber-ebpf-kubernetes/blob/55ec5fd/benchmarks/PROTOCOLE.md), le calcul existant exclut le rodage et produit moyenne et écart-type. Avant publication, il convient de contrôler le minimum de cinq mesures valides par configuration. Je n’ai modifié aucun fichier de benchmark. La sonde eBPF bonus est conditionnée à la fin du projet principal.

Les scripts, les manifestes et les preuves de cette contribution sont regroupés sous `remediation/e3/`. L’espace temporaire a été retiré après les contrôles. Le service initial dans `demo` et les deux agents Tetragon sont restés opérationnels.
