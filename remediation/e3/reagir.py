"""Traiter un incident puis quitter. Le mode --essai produit un signal bénin."""
import argparse
import json
import os
from pathlib import Path
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
import moteur as m


def notifier_local(event):
    recu = []

    class Reception(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/notification":
                self.send_error(404)
                return
            recu.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Reception) as serveur:
        thread = threading.Thread(target=serveur.handle_request, daemon=True)
        thread.start()
        texte = m.notifier(event, port_local=serveur.server_port)
        thread.join(timeout=3)
    m.verifier(recu == [{"text": texte}], "Corps du webhook incorrect")
    return recu[0]


def declencher(niveau, ref):
    if niveau == 2:
        code = """from pathlib import Path
import json,subprocess
def lire(nom):
    f=Path("/tmp/e3-"+nom+".txt")
    f.write_text("test")
    return subprocess.run(["/usr/bin/cat",str(f)], stdout=subprocess.DEVNULL,timeout=4).returncode
print(json.dumps([lire("ordinaire"),lire("blocage")]))"""
        normal = json.loads(m.kub("exec","e3-temoin","--","python","-IBc",code))
        observe = json.loads(m.kub("exec",ref["pod"],"--","python","-IBc",code))
        m.verifier(normal == [0,0] and observe == [0,-9], "Sigkill ou témoin incorrect")
        return {"temoin": normal, "cible": observe}
    code = """from pathlib import Path
p=Path('/tmp/e3-s6.lab/application.conf')
p.parent.mkdir(exist_ok=True)
print(p.write_bytes(b'couleur=bleu\\n'))"""
    taille = int(m.kub("exec",ref["pod"],"--","python","-IBc",code))
    m.verifier(taille == 13, "Fichier témoin incomplet")
    return {"octets": taille}


def requete(pod, ip):
    code = """import sys,urllib.request,urllib.error
try:
    with urllib.request.urlopen("http://"+sys.argv[1]+":8080/", timeout=1) as r:
        if r.status != 200 or r.read()!=b"ok": raise ValueError("Service inattendu")
        print("200")
except urllib.error.URLError as e:
    if not isinstance(e.reason, TimeoutError): raise
    print("expiration")
except TimeoutError:
    print("expiration")"""
    return m.kub("exec",pod,"--","python","-IBc",code,ip)


def reseau(ref, isole=False):
    cible, _ = m.courant(ref)
    temoin = m.objet("pod","e3-temoin")
    m.verifier(m.pret(temoin), "Pod témoin indisponible")
    resultats = {"entree":requete("e3-temoin",cible["status"]["podIP"]),
                 "sortie":requete(ref["pod"],temoin["status"]["podIP"]),
                 "local":requete(ref["pod"],"127.0.0.1")}
    attendu = "expiration" if isole else "200"
    m.verifier(resultats == {"entree":attendu, "sortie":attendu, "local":"200"},
               "État réseau non confirmé : "+str(resultats))
    return resultats


def incident(niveau, dossier, essai=False, slack=False):
    m.verifier(niveau in (1,2,3,4), "Niveau inconnu")
    m.verifier(not slack or (niveau == 1 and not essai), "Webhook externe uniquement en alerte explicite")
    dossier.mkdir(mode=0o700,parents=True,exist_ok=False)
    ref,agent,actives = m.prevol(avec_blocage=niveau == 2)
    m.enregistrer(dossier/"contexte.json",dict(niveau=niveau, essai=essai, identite=ref,
                   agent=agent, contexte=m.CTX, politiques=actives, date=m.maintenant()))
    if essai and niveau == 3:
        m.tracer(dossier,"avant : HTTP 200 dans les deux sens",**reseau(ref))
    with m.Flux(agent,ref) as flux:
        m.tracer(dossier,"ecoute Tetragon N"+str(niveau), uid=ref["uid"])
        if essai:
            controles = declencher(niveau,ref)
            m.enregistrer(dossier/"controles.json",controles)
        event = flux.suivant("e3-blocage" if niveau == 2 else "e3-ecriture", 20 if essai else 300)
    m.enregistrer(dossier/"evenement.json",event)
    m.tracer(dossier,"evenement "+event["politique"], evenement=event)
    m.courant(ref)
    if essai and niveau != 2:
        m.verifier(event["octets"] == controles["octets"], "Signal différent du témoin")
    if niveau == 1:
        if essai:
            m.enregistrer(dossier/"webhook-local.json", notifier_local(event))
            m.tracer(dossier,"webhook local HTTP 200, message verifie",externe=False)
        elif slack:
            m.notifier(event, url=os.environ.get("E3_SLACK_WEBHOOK"))
            m.tracer(dossier,"notification Slack confirmee",externe=True)
        else:
            m.tracer(dossier,"alerte locale uniquement")
    elif niveau == 2:
        m.tracer(dossier,"Sigkill confirme par Tetragon",action=event["action"])
        if essai:
            m.tracer(dossier,"cible : 0 puis -9, temoin : 0 puis 0")
    elif niveau == 3:
        m.etiqueter(ref, True)
        if essai:
            try:
                time.sleep(2)
                mesure = reseau(ref, True)
                m.tracer(dossier,"quarantaine : deux expirations, service local HTTP 200",**mesure)
            finally:
                m.etiqueter(ref, False)
            time.sleep(2)
            m.tracer(dossier,"retour : HTTP 200 dans les deux sens",**reseau(ref))
        else:
            m.tracer(dossier,"label pose, verifier separement le filtrage reseau")
    else:
        zone = m.conserver(dossier,ref,event)
        m.tracer(dossier,"preuve enregistree avant suppression",sha256=m.empreinte(zone/"incident.json"))
        nouveau = m.remplacer(zone,ref)
        m.enregistrer(dossier/"remplacement.json",nouveau)
        m.tracer(dossier,"nouveau pod pret, UID different",pod=nouveau["pod"],uid=nouveau["uid"])
        if essai:
            m.tracer(dossier,"nouveau pod : HTTP 200 dans les deux sens",**reseau(nouveau))
    m.tracer(dossier,"fin N"+str(niveau))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dossier", type=Path, help="Nouveau répertoire de preuves")
    cli.add_argument("--niveau",type=int,choices=[1,2,3,4],default=1)
    cli.add_argument("--essai",action="store_true",help="Déclencher le témoin et contrôler le résultat")
    cli.add_argument("--slack",action="store_true",help="Activer explicitement le webhook externe pour N1")
    args = cli.parse_args()
    incident(args.niveau,args.dossier,args.essai,args.slack)
