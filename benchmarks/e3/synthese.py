"""Agrège les séries comparables et rejette les fichiers incomplets."""
import csv
import math
import statistics
import sys
from pathlib import Path

from mesure import PHASES

METRICS = {
    "rps": "Débit (rép./s)",
    "p50_ms": "p50 (ms)",
    "p95_ms": "p95 (ms)",
    "p99_ms": "p99 (ms)",
    "app_mcpu": "CPU cible (mCPU)",
    "app_mib": "Mémoire cible (Mio)",
    "agent_mcpu": "CPU agents (mCPU)",
    "agent_mib": "Mémoire agents (Mio)",
}


def read(path, phase):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) < 5:
        raise ValueError(f"{path} : cinq répétitions minimum")
    for n, row in enumerate(rows, 1):
        if row["phase"] != phase or int(row["run"]) != n:
            raise ValueError(f"{path} : ordre ou phase incorrects")
        for key in (*METRICS, "seconds", "ok", "errors"):
            value = float(row[key])
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{path} : valeur incorrecte pour {key}")
            row[key] = value
        if not (0 < row["p50_ms"] <= row["p95_ms"] <= row["p99_ms"]):
            raise ValueError("Percentiles incohérents")
        if row["seconds"] < 15 or row["ok"] < 1 or not math.isclose(
                row["rps"], row["ok"] / row["seconds"], rel_tol=1e-4):
            raise ValueError("Durée ou débit incorrect")
        if (phase == "reference") != (row["agent_mib"] == 0):
            raise ValueError("Agent absent ou phase de référence contaminée")
    return rows


def summary(folder):
    samples = {p: read(folder / f"{p}.csv", p) for p in PHASES}
    durations = [r["seconds"] for rows in samples.values() for r in rows]
    if len({len(v) for v in samples.values()}) != 1 or max(durations) - min(durations) > 1:
        raise ValueError("Durées ou effectifs inégaux")
    lines = ["# Comparaison des trois configurations", "",
             f"{len(samples['reference'])} séries de {round(min(durations))} s par phase. "
             "Moyenne ± écart-type d’échantillon entre séries. "
             "Les percentiles sont calculés dans chaque série puis moyennés.", "",
             "| Mesure | Sans agent | Tetragon | Falco |", "|---|---:|---:|---:|"]
    for key, label in METRICS.items():
        cells = []
        for rows in samples.values():
            values = [r[key] for r in rows]
            cells.append(f"{statistics.mean(values):.2f} ± {statistics.stdev(values):.2f}")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    for key, label in (("ok", "Réponses valides"), ("errors", "Erreurs HTTP ou transport")):
        cells = [str(int(sum(r[key] for r in rows))) for rows in samples.values()]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    for key, label in (("rps", "Débit"), ("p95_ms", "Latence p95")):
        means = [statistics.mean(r[key] for r in rows) for rows in samples.values()]
        cells = [f"{100 * (m / means[0] - 1):+.2f} %" for m in means[1:]]
        lines.append(f"| {label}, variation relative | référence | " + " | ".join(cells) + " |")
    lines += ["", "Le CPU et la mémoire des agents additionnent les conteneurs des deux pods "
              "DaemonSet. Le contrôleur Tetragon est exclu. Les zéros de la référence "
              "indiquent l’absence d’agent.", "",
              "Les écarts décrivent cette machine et cette charge. Ces mesures ne permettent "
              "pas d’attribuer chaque variation au seul agent.", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print(summary(Path(sys.argv[1])), end="")
