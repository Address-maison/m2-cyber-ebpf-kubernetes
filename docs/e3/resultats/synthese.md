# Comparaison des trois configurations

5 séries de 20 s par phase. Moyenne ± écart-type d’échantillon entre séries. Les percentiles sont calculés dans chaque série puis moyennés.

| Mesure | Sans agent | Tetragon | Falco |
|---|---:|---:|---:|
| Débit (rép./s) | 210.46 ± 3.38 | 89.91 ± 3.21 | 80.82 ± 4.01 |
| p50 (ms) | 4.58 ± 0.15 | 6.30 ± 0.22 | 6.17 ± 0.25 |
| p95 (ms) | 6.04 ± 0.28 | 49.77 ± 0.41 | 56.45 ± 2.54 |
| p99 (ms) | 7.07 ± 0.72 | 65.58 ± 0.75 | 70.66 ± 2.60 |
| CPU cible (mCPU) | 510.25 ± 40.57 | 278.49 ± 30.24 | 241.68 ± 21.88 |
| Mémoire cible (Mio) | 14.94 ± 0.36 | 14.74 ± 0.19 | 14.58 ± 0.13 |
| CPU agents (mCPU) | 0.00 ± 0.00 | 257.86 ± 20.68 | 160.89 ± 13.26 |
| Mémoire agents (Mio) | 0.00 ± 0.00 | 317.32 ± 8.12 | 173.12 ± 4.21 |
| Réponses valides | 21050 | 8993 | 8089 |
| Erreurs HTTP ou transport | 0 | 0 | 0 |
| Débit, variation relative | référence | -57.28 % | -61.60 % |
| Latence p95, variation relative | référence | +723.33 % | +833.87 % |

Le CPU et la mémoire des agents additionnent les conteneurs des deux pods DaemonSet. Le contrôleur Tetragon est exclu. Les zéros de la référence indiquent l’absence d’agent.

Les écarts décrivent cette machine et cette charge. Ces mesures ne permettent pas d’attribuer chaque variation au seul agent.
