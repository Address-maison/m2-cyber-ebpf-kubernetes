
## Objectif
Mesurer l'impact de l'agent eBPF (Tetragon, puis Falco) sur les performances d'une application et sur les ressources du nœud.

## Configurations
baseline (sans agent), tetragon-0r (sans règle), tetragon-5r, tetragon-20r, falco.
Un seul agent installé à la fois.

## Charges
1. k6 sur nginx (service web, namespace demo) : débit fixe de 200 requêtes/s, 15 s de chauffe puis 60 s de mesure.
2. stress-ng (charge d'appels système) : à définir.

## Métriques
- k6 : débit réel, latence moyenne, médiane, p95, p99, max, taux d'échec, itérations perdues.
- Prometheus : CPU et mémoire des pods tetragon pendant l'essai.

## Conditions fixes
- Au moins 5 répétitions par configuration, moyenne et écart-type.
- Chrome et autres applications fermés, PC non utilisé pendant les essais.
- Un seul essai à la fois sur la machine, 45 s de pause entre deux essais.
- Le premier essai de chaque configuration (rodage) n'est pas compté.
- Noter free -h avant chaque essai (fichier .context.txt).
- Ne jamais écraser un résultat : un nouveau fichier horodaté par essai.

## Limites connues
- WSL2 partage ses ressources avec Windows : seules les comparaisons relatives comptent.
- Le générateur de charge tourne sur la même machine que le cluster.
- Les configurations sont mesurées à la suite : une dérive de la machine est possible.

## Test cumulatif des règles de détection (29 décembre)
- Chaque règle seule, sans charge : charge maximale de 1,7 à 4,7 sur 4 processeurs, aucune n'a déclenché la garde (seuil de 8).
- En cumul (règles 1, 2, 6, 4, puis 5) : la charge reste sous 3,6 avec quatre règles, et dépasse 8 à l'ajout de la règle 5 (8,17). Les règles ont été retirées automatiquement par la garde.
- Conséquence : le coût sous charge est mesuré avec les quatre règles qui tiennent ensemble (1, 2, 6 et 4). Les règles 3 et 5 ne sont pas mesurées en cumul.
