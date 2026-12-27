"""Réponse locale à un événement Tetragon, limitée au laboratoire E3."""
import hashlib
import http.client
import json
import queue
import re
import subprocess as sp
import threading
import time
from datetime import datetime, timezone

CTX, NS = "kind-securite-ebpf", "e3-remediation"
CHEMIN = "/tmp/e3-s6.lab/application.conf"
BLOCAGE = "/tmp/e3-blocage.txt"
REGLES = {"e3-ecriture": "TP_MODE_MONITOR_ONLY", "e3-blocage": "TP_MODE_ENFORCE"}
OBSERVATION = {"e3-ecriture": REGLES["e3-ecriture"]}


def verifier(condition, message):
    if not condition:
        raise RuntimeError(message)


def maintenant():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def kub(*args, ns=NS, entree=None):
    cmd = ["kubectl", "--context", CTX, "-n", ns, *args]
    return sp.check_output(cmd, text=True, input=entree, timeout=30).strip()


def objet(*args, ns=NS):
    return json.loads(kub("get", *args, "-o", "json", ns=ns))


def pret(pod):
    return not pod["metadata"].get("deletionTimestamp") and any(
        c["type"] == "Ready" and c["status"] == "True" for c in pod["status"].get("conditions", []))


def unique(pods):
    verifier(len(pods) == 1, "Un seul pod par rôle est requis")
    return pods[0]


def parent(item, genre):
    ref = unique([r for r in item["metadata"]["ownerReferences"] if r.get("controller")])
    verifier(ref["kind"] == genre, "Propriétaire incorrect")
    controleur = objet(genre.lower(), ref["name"])
    verifier(controleur["metadata"]["uid"] == ref["uid"], "Propriétaire remplacé")
    return controleur


def cible(pod):
    meta = pod["metadata"]
    labels = meta["labels"]
    verifier(meta["namespace"] == NS and re.fullmatch(r"e3-cible-[a-z0-9]+-[a-z0-9]+", meta["name"])
             and labels.get("app") == "e3-cible" and labels.get("intervention") == "autorisee"
             and pret(pod), "Pod hors périmètre ou indisponible")
    cont = unique(pod["status"]["containerStatuses"])
    verifier(cont["name"] == "service" and cont["ready"] and cont["containerID"]
             and pod["spec"]["containers"][0]["image"] == "vuln-app:0.1", "Conteneur inattendu")
    return dict(pod=meta["name"], uid=meta["uid"], conteneur=cont["containerID"],
                noeud=pod["spec"]["nodeName"], image=cont["imageID"])


def courant(reference=None):
    pod = unique(objet("pods", "-l", "app=e3-cible")["items"])
    identite = cible(pod)
    if reference is not None:
        verifier(identite == reference, "L'identité du pod a changé")
    dep = parent(parent(pod, "ReplicaSet"), "Deployment")
    verifier(dep["metadata"]["name"] == "e3-cible" and dep["spec"]["replicas"] == 1,
             "Déploiement inattendu")
    return pod, identite


def prevol(avec_blocage=False):
    verifier(sp.check_output(["kubectl", "config", "current-context"], text=True).strip() == CTX,
             "Contexte kind local requis")
    verifier(objet("namespace", NS)["metadata"]["labels"].get("projet") == NS, "Espace non dédié")
    pod, ref = courant()
    agents = objet("pods", "-l", "app.kubernetes.io/name=tetragon",
                   "--field-selector", "spec.nodeName="+ref["noeud"], ns="kube-system")["items"]
    agent = unique([a for a in agents if pret(a)])["metadata"]["name"]
    base = ["exec", agent, "-c", "tetragon", "--", "tetra"]
    liste = json.loads(kub(*base, "tracingpolicy", "list", "-o", "json", ns="kube-system"))
    actives = {p["name"]: p["mode"] for p in liste["policies"]
               if p.get("namespace") == NS and p.get("enabled") and p.get("hook_statuses")
               and all(h["state"] == "STATUS_LOADED" for h in p["hook_statuses"])}
    verifier(actives == REGLES or (not avec_blocage and actives == OBSERVATION),
             "Vérifier les modes et le chargement des politiques E3")
    verifier("quarantaine" not in pod["metadata"]["labels"], "Quarantaine déjà active")
    return ref, agent, actives


def valider(e, ref, debut):
    """Sélection stricte, sans utiliser un nom de cible fourni par le journal pour agir."""
    try:
        k = e["process_kprobe"]
        p = k["process"]
        pod = p["pod"]
        # Tetragon utilise des nanosecondes, Python 3.10 attend des microsecondes.
        seconde, _, fraction = e["time"].removesuffix("Z").partition(".")
        if not e["time"].endswith("Z"):
            return None
        t = datetime.fromisoformat(seconde + "." + (fraction+"000000")[:6] + "+00:00").timestamp()
        if not (debut <= t <= time.time()+1 and time.time()-t < 20):
            return None
        if (pod["namespace"], pod["name"], pod["uid"], pod["container"]["id"]) != (
                NS, ref["pod"], ref["uid"], ref["conteneur"]):
            return None
        nom = k["policy_name"]
        if nom == "e3-ecriture":
            if (k["function_name"] != "vfs_write" or k["action"] != "KPROBE_ACTION_POST"
                    or k["args"][0]["file_arg"]["path"] != CHEMIN or int(k["return"]["long_arg"]) <= 0):
                return None
        elif nom == "e3-blocage":
            if (k["action"] != "KPROBE_ACTION_SIGKILL" or k["args"][0]["string_arg"] != BLOCAGE
                    or p["binary"] != "/usr/bin/cat"):
                return None
        else:
            return None
        return dict(heure=e["time"], politique=nom, fonction=k["function_name"], action=k["action"],
                    pod=ref["pod"], uid=ref["uid"], namespace=NS, programme=p["binary"],
                    chemin=CHEMIN if nom == "e3-ecriture" else BLOCAGE,
                    octets=int(k["return"]["long_arg"]) if nom == "e3-ecriture" else None)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
        return None


class Flux:
    def __init__(self, agent, ref):
        self.ref = ref
        self.file = queue.Queue()
        self.commande = ["kubectl", "--context", CTX, "-n", "kube-system", "exec", agent,
                         "-c", "tetragon", "--", "tetra", "getevents", "-o", "json",
                         "--namespace", NS, "--event-types", "PROCESS_KPROBE"]

    def lire(self):
        for ligne in self.proc.stdout:
            try:
                self.file.put(json.loads(ligne))
            except json.JSONDecodeError:
                continue
        self.file.put(None)

    def __enter__(self):
        self.debut = time.time()
        self.proc = sp.Popen(self.commande, stdout=sp.PIPE, text=True, stdin=sp.DEVNULL)
        threading.Thread(target=self.lire, daemon=True).start()
        time.sleep(2)
        return self

    def suivant(self, politique, delai=15):
        fin = time.monotonic() + delai
        while time.monotonic() < fin:
            try:
                brut = self.file.get(timeout=max(0.01, fin-time.monotonic()))
            except queue.Empty:
                break
            verifier(brut is not None, "Flux interrompu")
            event = valider(brut, self.ref, self.debut)
            if event:
                verifier(event["politique"] == politique, "Événement inattendu pendant l'essai")
                return event
        raise TimeoutError("Aucun événement correspondant")

    def __exit__(self, *_):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=4)
        except sp.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


def enregistrer(fichier, donnees):
    with fichier.open("x", encoding="utf-8") as f:
        json.dump(donnees, f, ensure_ascii=False, indent=2)
        f.write("\n")


def tracer(dossier, etape, **detail):
    objet_log = dict(date=maintenant(), etape=etape, **detail)
    with (dossier / "journal.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(objet_log, ensure_ascii=False)+"\n")
    print(etape, flush=True)


def notifier(event, *, url=None, port_local=None):
    """Aucune redirection. Seul le message minimal sort, jamais les logs ni le secret."""
    texte = f"E3 | {NS} | {event['pod']} | {event['politique']} | écriture confirmée"
    if port_local:
        conn = http.client.HTTPConnection("127.0.0.1", port_local, timeout=4)
        chemin = "/notification"
    else:
        verifier(url and re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", url),
                 "Configurer le webhook Slack hors du dépôt")
        conn = http.client.HTTPSConnection("hooks.slack.com", timeout=4)
        chemin = url.removeprefix("https://hooks.slack.com")
    try:
        conn.request("POST", chemin, json.dumps({"text": texte}), {"Content-Type": "application/json"})
        rep = conn.getresponse()
        verifier(rep.status == 200 and rep.read(16).strip() == b"ok", "Notification refusée")
    except (OSError, http.client.HTTPException):
        raise RuntimeError("Échec du transport de la notification") from None
    finally:
        conn.close()
    return texte


def etiqueter(ref, actif):
    pod, _ = courant(ref)
    labels = pod["metadata"]["labels"]
    verifier((labels.get("quarantaine") is None if actif else labels.get("quarantaine") == "active"),
             "État de quarantaine inattendu")
    if actif:
        regle = unique(objet("networkpolicies")["items"])["spec"]
        verifier(regle["podSelector"] == {"matchLabels": {"app":"e3-cible","quarantaine":"active"}}
                 and set(regle["policyTypes"]) == {"Ingress","Egress"}
                 and not regle.get("ingress") and not regle.get("egress"), "Politique réseau inattendue")
    patch = [{"op":"test","path":"/metadata/uid","value":ref["uid"]},
             {"op":"test","path":"/metadata/resourceVersion","value":pod["metadata"]["resourceVersion"]},
             {"op":"add","path":"/metadata/labels/quarantaine","value":"active"} if actif else
             {"op":"remove","path":"/metadata/labels/quarantaine"}]
    kub("patch", "pod", ref["pod"], "--type=json", "-p", json.dumps(patch))


def empreinte(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def conserver(dossier, ref, event):
    pod, _ = courant(ref)
    zone = dossier / "avant-suppression"
    zone.mkdir(mode=0o700)
    log = kub("logs", ref["pod"], "-c", "service", "--tail=30")
    verifier("Service de test E3 prêt" in log.splitlines(), "Journal de la cible indisponible")
    # Seul le message de démarrage autorisé est retenu, aucune donnée applicative.
    enregistrer(zone/"incident.json", {"capture": maintenant(), "evenement": event, "identite": ref,
                                      "phase": pod["status"]["phase"], "creation": pod["metadata"]["creationTimestamp"],
                                      "log_filtre": "Service de test E3 prêt"})
    enregistrer(zone/"empreinte.json", {"incident.json": empreinte(zone/"incident.json")})
    return zone


def remplacer(zone, ref):
    doc = zone/"incident.json"
    hashes = json.loads((zone/"empreinte.json").read_text(encoding="utf-8"))
    verifier(empreinte(doc) == hashes["incident.json"], "Preuve modifiée")
    preuve = json.loads(doc.read_text(encoding="utf-8"))
    verifier(preuve["identite"] == ref and preuve["evenement"]["uid"] == ref["uid"]
             and preuve["evenement"]["politique"] == "e3-ecriture", "Preuve incohérente")
    courant(ref)
    options = dict(kind="DeleteOptions", apiVersion="v1", preconditions={"uid": ref["uid"]})
    kub("delete", "--raw=/api/v1/namespaces/"+NS+"/pods/"+ref["pod"], "-f", "-", entree=json.dumps(options))
    fin = time.monotonic()+80
    while time.monotonic() < fin:
        liste = objet("pods", "-l", "app=e3-cible")["items"]
        if len(liste)==1 and pret(liste[0]) and liste[0]["metadata"]["uid"] != ref["uid"]:
            _, nouveau = courant()
            verifier(nouveau["uid"] != ref["uid"], "UID inchangé")
            return nouveau
        time.sleep(1)
    raise TimeoutError("Remplacement non confirmé, ne pas relancer automatiquement")
