"""Lot fonctionnel R6 sur le seul pod de laboratoire. Ne mesure aucune performance."""
import hashlib
import json
from pathlib import Path
import queue
import sys
import time
from datetime import datetime
import moteur as m

PROGRAMME = r'''
from pathlib import Path
import json,time,hashlib
c=Path("/tmp/e3-s6.lab/application.conf")
c.parent.mkdir(exist_ok=True)
j=c.with_name("journal.txt")
for n in range(1,6):
    for nom in ("initialisation","lecture","modification","voisin","restauration"):
        time.sleep(0.35)
        debut=time.time()
        if nom=="voisin":
            j.write_text("test\n")
        elif nom!="lecture":
            c.write_text("couleur=vert\n" if nom=="modification" else "couleur=bleu\n")
        contenu=c.read_bytes()
        fin=time.time()
        print(json.dumps(dict(tour=n,operation=nom,debut=debut,fin=fin,
                              sha256=hashlib.sha256(contenu).hexdigest())),flush=True)
'''


def bilan(actions, events):
    scenarios = ["initialisation","lecture","modification","voisin","restauration"]
    m.verifier([(a["tour"],a["operation"]) for a in actions] ==
               [(i,n) for i in range(1,6) for n in scenarios], "Lot R6 incomplet")
    m.verifier(all(a["fin"]+.1 < b["debut"] for a,b in zip(actions,actions[1:])), "Intervalles ambigus")
    hits = set()
    for e in events:
        t = datetime.fromisoformat(e["heure"][:26]+"+00:00").timestamp()
        ids = [i for i,a in enumerate(actions) if a["debut"]-.05 <= t <= a["fin"]+.05]
        m.verifier(len(ids)==1 and e["politique"]=="e3-ecriture" and e["chemin"]==m.CHEMIN,
                   "Événement R6 incohérent")
        hits.add(ids[0])
    cibles = set()
    for i,a in enumerate(actions):
        couleur = "vert" if a["operation"] in ("modification","voisin") else "bleu"
        m.verifier(a["sha256"] == hashlib.sha256(("couleur="+couleur+"\n").encode()).hexdigest(),
                   "Relecture de la configuration incorrecte")
        if a["operation"] not in ("lecture","voisin"):
            cibles.add(i)
    return dict(ecritures=len(cibles), detectees=len(cibles & hits), temoins=len(actions)-len(cibles),
                faux_positifs=len(hits-cibles), manques=len(cibles-hits))


def mesurer(fichier):
    m.verifier(not fichier.exists(),"Choisir un nom de sortie neuf")
    ref,agent,_ = m.prevol()
    events = []
    with m.Flux(agent,ref) as flux:
        lignes = m.kub("exec","-i",ref["pod"],"--","python","-IB","-",entree=PROGRAMME)
        actions = [json.loads(l) for l in lignes.splitlines()]
        time.sleep(4)
        m.verifier(flux.proc.poll() is None,"Flux interrompu")
        while True:
            try:
                brut = flux.file.get_nowait()
            except queue.Empty:
                break
            event = m.valider(brut,ref,flux.debut)
            m.verifier(event is not None, "Événement inattendu pendant le lot R6")
            events.append(event)
    m.verifier(events,"Aucune donnée de collecte")
    resultat = bilan(actions,events)
    m.enregistrer(fichier,dict(cible=ref,actions=actions,evenements=events,bilan=resultat))
    print("R6 - 5 passages, 25 actions, controle du contenu par SHA-256")
    print("Ecritures detectees : {detectees}/{ecritures}".format(**resultat))
    print("Faux positifs : {faux_positifs}/{temoins}".format(**resultat))
    print("Manques : {manques}".format(**resultat))


if __name__ == "__main__":
    mesurer(Path(sys.argv[1]))
