"""Activités inoffensives du laboratoire. À lancer par mesurer.py via l'entrée standard."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request


def essai(numero, nom, cible, action):
    time.sleep(0.30)
    debut = time.time_ns()
    resultat = action()
    fin = time.time_ns()
    print(json.dumps(dict(id=f"{numero}-{nom}", debut_ns=debut, fin_ns=fin,
                          signal=cible, resultat=resultat)), flush=True)


def lancer(*args, entree=None):
    return subprocess.run(list(args), input=entree, check=True, timeout=5,
                          stdout=subprocess.PIPE).stdout.decode().strip()


def verifier_page():
    with urllib.request.urlopen("http://127.0.0.1:5000/", timeout=3) as r:
        if r.status != 200:
            raise RuntimeError("Réponse HTTP inattendue")
        return {"statut": r.status}


def fichier(numero):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="e3-s6.") as dossier:
        conf = Path(dossier) / "application.conf"

        def ecrire(couleur):
            contenu = f"couleur={couleur}\n".encode()
            lancer("/usr/bin/tee", str(conf), entree=contenu)
            lu = conf.read_bytes()
            if lu != contenu:
                raise RuntimeError("Contenu du témoin inattendu")
            return {"chemin": str(conf), "couleur": couleur, "octets": len(lu),
                    "sha256": hashlib.sha256(lu).hexdigest()}

        essai(numero, "creation", "R6", lambda: ecrire("bleu"))
        essai(numero, "lecture", "-", lambda: lancer("/usr/bin/cat", str(conf)))
        essai(numero, "modification", "R6", lambda: ecrire("vert"))
        essai(numero, "empreinte", "-", lambda: lancer("/usr/bin/sha256sum", str(conf)).split()[0])
        essai(numero, "restauration", "R6", lambda: ecrire("bleu"))
        essai(numero, "journal", "-", lambda: lancer(
            "/usr/bin/tee", str(Path(dossier) / "journal.txt"), entree=b"test\n"))


if __name__ == "__main__":
    if sys.argv[1:] == ["http"]:
        for tour in range(1, 4):
            essai(tour, "http", "-", verifier_page)
    elif sys.argv[1:] == ["temoin"] and os.geteuid() == 10001:
        for tour in range(1, 4):
            # Seule la version est demandée. Aucun accès aux ressources du nœud.
            for outil in ("mount", "nsenter"):
                essai(tour, outil, "R5", lambda: lancer("/usr/bin/" + outil, "--version"))
            essai(tour, "liste", "-", lambda: lancer("/usr/bin/ls", "/app/app.py"))
            essai(tour, "script", "-", lambda: lancer("/bin/sh", "-c", "true"))
            fichier(tour)
    else:
        raise SystemExit("Pod ou mode de test incorrect")
