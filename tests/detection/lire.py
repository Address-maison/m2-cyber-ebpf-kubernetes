"""Relecture locale des preuves communes et exemples de corrélation E3."""
from collections import Counter
import json
from pathlib import Path

preuves = Path(__file__).resolve().parents[2] / "docs/regles/preuves"
compte = Counter()
for chemin in sorted(preuves.glob("r[1-4]-all-raw*.json")):
    with chemin.open() as fichier:
        for ligne in fichier:
            contenu = json.loads(ligne).get("process_kprobe")
            if contenu:
                compte[contenu["policy_name"]] += 1
print("Traces de Binta - nombre de process_kprobe par politique")
for nom, n in sorted(compte.items()):
    print(f"{n:2}  {nom}")

print("\nPremier passage E3 - heures UTC et cible")
for outil in ["tetragon", "falco"]:
    with (preuves / "detection-e3" / (outil + ".jsonl")).open() as fichier:
        for ligne in fichier:
            e = json.loads(ligne)
            if e["essai"].startswith("1-"):
                octets = (e.get("retour") or {}).get("long_arg", "")
                print(f"{outil:9} {e['time'][11:23]} {e['regle']} {e['cible']} {octets}".rstrip())
