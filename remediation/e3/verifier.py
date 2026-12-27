"""Relecture locale des preuves. Aucun accès au cluster."""
import json
from pathlib import Path
import sys
import moteur as m
from mesurer_r6 import bilan


def lire(f):
    return json.loads(f.read_text(encoding="utf-8"))


def verifier(dossier):
    seul = dossier / "alerte-seule"
    if seul.is_dir():
        ctx = lire(seul/"contexte.json")
        alerte = lire(seul/"evenement.json")
        m.verifier(ctx["politiques"] == m.OBSERVATION and alerte["politique"] == "e3-ecriture"
                   and alerte["uid"] == ctx["identite"]["uid"] and alerte["octets"] == 13
                   and alerte["pod"] in lire(seul/"webhook-local.json")["text"],
                   "Contrôle en observation seule incohérent")
        print("N1  Second passage sans politique de blocage confirme")
    for n in range(1,5):
        d = dossier / f"n{n}"
        contexte, event, controles = [lire(d / (k+".json")) for k in ("contexte","evenement","controles")]
        lignes = [json.loads(x) for x in (d/"journal.jsonl").read_text(encoding="utf-8").splitlines()]
        ref = contexte["identite"]
        m.verifier(contexte["niveau"] == n and contexte["essai"] and contexte["contexte"] == m.CTX
                   and (contexte["politiques"] == m.REGLES or
                        (n != 2 and contexte["politiques"] == m.OBSERVATION)), "Contexte incorrect")
        m.verifier(lignes[-1]["etape"] == "fin N"+str(n) and
                   [l["date"] for l in lignes] == sorted(l["date"] for l in lignes), "Journal incomplet")
        m.verifier(event["uid"] == ref["uid"] and event["pod"] == ref["pod"] and event["namespace"] == m.NS
                   and [x["evenement"] for x in lignes if "evenement" in x] == [event], "Événement incohérent")
        if n == 2:
            m.verifier(event["action"] == "KPROBE_ACTION_SIGKILL" and event["chemin"] == m.BLOCAGE
                       and event["politique"] == "e3-blocage" and event["programme"] == "/usr/bin/cat"
                       and controles == {"cible":[0,-9], "temoin":[0,0]}, "Blocage incohérent")
            print("N2  SIGKILL : code -9, trois lectures temoins reussies")
            continue
        m.verifier(event["politique"] == "e3-ecriture" and event["chemin"] == m.CHEMIN
                   and event["octets"] == controles["octets"] == 13, "Écriture incohérente")
        if n == 1:
            retour = lire(d/"webhook-local.json")
            m.verifier(set(retour)=={"text"} and ref["pod"] in retour["text"] and "e3-ecriture" in retour["text"]
                       and any(l.get("externe") is False and "200" in l["etape"] for l in lignes), "Webhook local")
            print("N1  Journal et webhook local HTTP 200")
            continue
        tests = [(x["entree"],x["sortie"],x["local"]) for x in lignes if "entree" in x]
        ok = ("200","200","200")
        if n == 3:
            m.verifier(tests == [ok,("expiration","expiration","200"),ok], "Contrôles réseau absents")
            print("N3  Isolement bidirectionnel et retour du service")
        if n == 4:
            zone = d/"avant-suppression"
            preuve = lire(zone/"incident.json")
            nouveau = lire(d/"remplacement.json")
            sha = m.empreinte(zone/"incident.json")
            enregistre = next(x for x in lignes if "sha256" in x)
            remplace = next(x for x in lignes if x.get("uid") == nouveau["uid"])
            m.verifier(enregistre["sha256"] == sha == lire(zone/"empreinte.json")["incident.json"]
                       and preuve["identite"] == ref and preuve["evenement"] == event
                       and preuve["capture"] <= enregistre["date"] < remplace["date"], "Preuve N4 incohérente")
            m.verifier(nouveau["uid"] != ref["uid"] and nouveau["conteneur"] != ref["conteneur"]
                       and nouveau["image"] == ref["image"] and tests == [ok], "Remplacement non vérifié")
            print("N4  Empreinte correcte, UID renouvele, HTTP 200")
    lot = lire(dossier/"r6.json")
    resultat = bilan(lot["actions"],lot["evenements"])
    m.verifier(resultat == lot["bilan"] and all(e["uid"] == lot["cible"]["uid"] for e in lot["evenements"]),
               "Lot R6 incohérent")
    print("R6  {detectees}/{ecritures} ecritures, {faux_positifs}/{temoins} faux positifs".format(**resultat))


if __name__ == "__main__":
    verifier(Path(sys.argv[1]))
