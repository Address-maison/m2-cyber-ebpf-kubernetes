"""Exercice local de permissions. Tous les objets sont créés par ce programme."""
import errno
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

CAS = ("temoin", "privileges-simules", "mount-fictif", "nsenter-fictif", "socket-fictif")


def journal(message):
    print(datetime.now(timezone.utc).isoformat(timespec="milliseconds"), message, flush=True)


def connexion_locale(nom):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect(nom)


def exercice(cas, dossier):
    if cas in ("temoin", "privileges-simules"):
        fichier = dossier / "temoin.txt"
        fichier.write_bytes(b"temoin")
        if fichier.read_bytes() != b"temoin":
            raise RuntimeError("Échec du témoin de lecture")
        if cas == "privileges-simules":
            fichier.chmod(0o000)
            action = fichier.read_bytes
        else:
            journal("temoin | lecture locale autorisée")
            return 0
    elif cas == "socket-fictif":
        # Socket sans protocole applicatif. Il n'existe que dans ce répertoire privé.
        nom = str(dossier / "test-local.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as service:
            service.bind(nom)
            service.listen(2)
            connexion_locale(nom)
            journal("socket-fictif | connexion témoin autorisée avant retrait des droits")
            Path(nom).chmod(0o000)
            return attendre_refus(cas, lambda: connexion_locale(nom))
    elif cas in ("mount-fictif", "nsenter-fictif"):
        # Texte inerte, sans interpréteur ni bit d'exécution. Aucun outil système.
        fichier = dossier / (cas + ".txt")
        fichier.write_bytes(b"SIMULATION S5")
        fichier.chmod(0o400)

        def action():
            subprocess.run([str(fichier)], shell=False, timeout=2, check=True)
    else:
        raise ValueError(cas)
    return attendre_refus(cas, action)


def attendre_refus(cas, action):
    try:
        action()
    except PermissionError as erreur:
        if erreur.errno != errno.EACCES:
            raise
        journal(f"{cas} | refus local EACCES ({erreur.errno})")
        return errno.EACCES
    raise RuntimeError("Accès inattendu au témoin " + cas)


def main():
    if os.geteuid() == 0:
        raise RuntimeError("Ce test doit rester non privilégié")
    if len(sys.argv) > 1:
        with tempfile.TemporaryDirectory(prefix="s5-", dir="/tmp") as chemin:
            return exercice(sys.argv[1], Path(chemin))
    journal(f"Début de la simulation S5 | UID {os.geteuid()} | ressources fictives")
    for cas in CAS:
        proc = subprocess.run([sys.executable, "-I", "-B", __file__, cas], timeout=10)
        attendu = 0 if cas == "temoin" else errno.EACCES
        if proc.returncode != attendu:
            raise RuntimeError(f"{cas} | code reçu {proc.returncode}, attendu {attendu}")
    journal("Fin | 1 témoin de lecture réussi et 4 refus locaux attendus | aucune évasion")
    return 0


if __name__ == "__main__":
    sys.exit(main())
