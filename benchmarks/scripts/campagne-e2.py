#!/usr/bin/env python3
"""Campagne E2 : sans agent / Falco / Tetragon, avec les scripts d'essai d'Astou.
A lancer depuis la racine du depot, sur la branche issue de bench/protocole.

  python3 benchmarks/scripts/campagne-e2.py test       un seul essai par cas (falco, tetragon)
  python3 benchmarks/scripts/campagne-e2.py            campagne complete (environ 1 h 30)
  python3 benchmarks/scripts/campagne-e2.py controle   verifie les mesures CPU (1 minute)
  python3 benchmarks/scripts/campagne-e2.py resume     recalcule le resume
  python3 benchmarks/scripts/campagne-e2.py restaurer  rallume Tetragon et Falco

Protocole suivi : essai 0 = rodage non compte, essais 1 a 5 comptes, 45 s de pause,
un seul agent actif a la fois. Si c'est coupe, relancer la meme commande : elle reprend.
"""
import csv
import glob
import json
import os
import statistics
import subprocess
import sys
import time

CONTEXTE = "kind-ebpf-lab"
NOEUDS = ["ebpf-lab-control-plane", "ebpf-lab-worker"]
AGENTS = {
    "tetragon": {"ns": "kube-system", "ds": "tetragon"},
    "falco": {"ns": "falco", "ds": "falco"},
}
# nom de la serie -> agent actif (tetragon4r = Tetragon avec les 4 regles du namespace demo)
SERIES = {"baseline-e2": None, "falco-e2": "falco", "tetragon4r-e2": "tetragon"}
REGLES = {"detect-shell-interactif", "detect-lecture-fichiers-sensibles",
          "detect-reverse-shell", "detect-execution-tmp"}
TYPES = ["k6", "exec"]
CHAMPS = ["type", "serie", "essai", "cpu_coeurs", "memoire_mo", "charge_machine", "fichier"]
T1, T2 = 25, 60   # CPU mesure entre 25 s et 60 s apres le debut de l'essai


def run(args, essais=1, timeout=180):
    """Lance une commande ; reessaie si l'API du cluster a un hoquet."""
    err = ""
    for i in range(essais):
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            if p.returncode == 0:
                return p.stdout
            err = p.stderr.strip()
        except subprocess.TimeoutExpired:
            err = "delai depasse"
        if i + 1 < essais:
            time.sleep(5)
    raise RuntimeError(f"{' '.join(args)}\n  -> {err}")


def k(*args, essais=3, timeout=180):
    return run(["kubectl", "--context", CONTEXTE, *args], essais, timeout)


def verifier():
    noms = run(["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Status}}"]).splitlines()
    autres = [n.split("|")[0] for n in noms
              if "kindest/node" in n and n.split("|")[0] not in NOEUDS]
    if autres:
        sys.exit("STOP : un autre cluster est allume (ou en pause) et fausserait la mesure,\n"
                 "car tous les clusters kind partagent le meme noyau. Arrete-le avec :\n"
                 f"  docker stop {' '.join(autres)}")
    actifs = {n.split("|")[0]: n.split("|")[2] for n in noms}
    for n in NOEUDS:
        if n not in actifs:
            sys.exit(f"STOP : {n} n'est pas demarre. Fais : docker start {n}")
        if "Paused" in actifs[n]:
            sys.exit(f"STOP : {n} est en pause. Fais : docker unpause {n}")
    for a in AGENTS.values():
        k("-n", a["ns"], "get", "ds", a["ds"])
    k("-n", "demo", "rollout", "status", "deploy/web", "--timeout=120s")
    if not k("-n", "demo", "get", "svc", "web", "--ignore-not-found").strip():
        print("Le service web n'existe pas : je le cree.")
        k("-n", "demo", "expose", "deployment", "web", "--port=80")
    presentes = {p["metadata"]["name"] for p in json.loads(
        k("-n", "demo", "get", "tracingpolicynamespaced", "-o", "json"))["items"]}
    if presentes != REGLES:
        sys.exit("STOP : les regles du namespace demo ne sont pas tes 4 regles.\n"
                 f"  manquantes : {sorted(REGLES - presentes)}\n  en trop : {sorted(presentes - REGLES)}")
    if run(["kubectl", "config", "current-context"]).strip() != CONTEXTE:
        sys.exit(f"STOP : fais d'abord : kubectl config use-context {CONTEXTE}")


def pods_agent(nom):
    a = AGENTS[nom]
    pods = json.loads(k("-n", a["ns"], "get", "pods", "-o", "json"))["items"]
    return [p for p in pods if any(o["kind"] == "DaemonSet" and o["name"] == a["ds"]
                                   for o in p["metadata"].get("ownerReferences", []))]


def regler_agent(nom, actif):
    """Eteint ou rallume un agent, sans le desinstaller."""
    a = AGENTS[nom]
    valeur = None if actif else "oui"
    patch = {"spec": {"template": {"spec": {"nodeSelector": {"bench-eteint": valeur}}}}}
    k("-n", a["ns"], "patch", "ds", a["ds"], "-p", json.dumps(patch))
    fin = time.time() + 300
    while time.time() < fin:
        pods = pods_agent(nom)
        if not actif and not pods:
            return
        if actif and len(pods) == len(NOEUDS) and all(
                "deletionTimestamp" not in p["metadata"]
                and p["status"].get("containerStatuses")
                and all(c["ready"] for c in p["status"]["containerStatuses"]) for p in pods):
            return
        time.sleep(3)
    raise RuntimeError(f"{nom} n'est pas {'pret' if actif else 'arrete'} apres 5 minutes")


def activer(agent, repos):
    for nom in AGENTS:
        if nom != agent:
            regler_agent(nom, False)
    if agent:
        regler_agent(agent, True)
    time.sleep(repos)


def stats_agent(agent):
    """Temps CPU cumule (ns, avec horodatage) par conteneur, et memoire totale (octets)."""
    a = AGENTS[agent]
    noms = {p["metadata"]["name"] for p in pods_agent(agent)}
    cpu, mem, principaux = {}, 0, 0
    for noeud in NOEUDS:
        sortie = run(["docker", "exec", noeud, "crictl", "stats", "-o", "json"], 3)
        for s in json.loads(sortie).get("stats", []):
            lab = s["attributes"].get("labels", {})
            if (lab.get("io.kubernetes.pod.namespace") != a["ns"]
                    or lab.get("io.kubernetes.pod.name") not in noms):
                continue
            try:
                ligne = (int(s["cpu"]["usageCoreNanoSeconds"]["value"]), int(s["cpu"]["timestamp"]))
                octets = int(s["memory"]["workingSetBytes"]["value"])
            except (KeyError, TypeError):
                continue   # conteneur termine (initialisation) : il n'a plus de mesures
            cpu[s["attributes"]["id"]] = ligne
            mem += octets
            principaux += lab.get("io.kubernetes.container.name") == agent
    if principaux != len(NOEUDS):
        raise RuntimeError(f"mesures CPU trouvees pour {principaux} conteneur(s) {agent} "
                           f"au lieu de {len(NOEUDS)}")
    return cpu, mem


def coeurs(avant, apres):
    """Nombre moyen de coeurs utilises entre deux releves."""
    if set(avant) != set(apres):
        raise RuntimeError("l'agent a redemarre pendant la mesure")
    total = 0.0
    for i in apres:
        dt = apres[i][1] - avant[i][1]
        if dt > 0:
            total += (apres[i][0] - avant[i][0]) / dt
        elif apres[i][0] != avant[i][0]:
            raise RuntimeError("horodatage CPU incoherent")
    return total


def controler():
    """Controle rapide : les mesures CPU et memoire marchent-elles pour les deux agents ?"""
    for agent in AGENTS:
        regler_agent(agent, True)
        a = stats_agent(agent)
        time.sleep(10)
        b = stats_agent(agent)
        c = coeurs(a[0], b[0])
        if c <= 0:
            raise RuntimeError(f"CPU nul pour {agent} : mesure suspecte")
        print(f"{agent:<9} OK   cpu={c:.4f} coeur   memoire={b[1] / 1048576:.0f} Mo")


def releve(agent):
    if agent:
        return stats_agent(agent)
    # meme travail sans agent, pour ne pas avantager la baseline
    for noeud in NOEUDS:
        run(["docker", "exec", noeud, "crictl", "stats", "-o", "json"], 3)
    return None


def attendre(proc, debut, secondes):
    while time.time() - debut < secondes:
        if proc.poll() is not None:
            return False
        time.sleep(0.5)
    return True


def essai(typ, serie, agent, num, suffixe):
    nom = ("exec-" if typ == "exec" else "") + serie + suffixe
    charge = open("/proc/loadavg").read().split()[0]
    journal = open("/tmp/campagne-e2.log", "w+")
    debut = time.time()
    proc = subprocess.Popen(["bash", f"benchmarks/scripts/run-{typ}.sh", nom, str(num)],
                            stdout=journal, stderr=subprocess.STDOUT)
    try:
        a = releve(agent) if attendre(proc, debut, T1) else None
        b = releve(agent) if attendre(proc, debut, T2) else None
        encore = proc.poll() is None
        code = proc.wait(timeout=600)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"essai {nom} {num} trop long")
    finally:
        if proc.poll() is None:
            proc.kill()
    journal.seek(0)
    texte = journal.read()
    journal.close()
    if code:
        raise RuntimeError(f"essai {nom} {num} en echec :\n{texte[-800:]}")
    trouves = sorted(glob.glob(f"benchmarks/results/raw/*_{nom}_run{num}.json"))
    if not trouves:
        raise RuntimeError("fichier de resultat introuvable")
    try:
        json.load(open(trouves[-1]))
    except ValueError:
        raise RuntimeError(f"resultat illisible : {trouves[-1]}")
    cpu = mem = ""
    if agent:
        if not (a and b and encore):
            raise RuntimeError("essai fini trop tot pour mesurer le CPU")
        cpu = round(coeurs(a[0], b[0]), 4)
        mem = round(b[1] / 1048576, 1)
    return {"type": typ, "serie": serie, "essai": num, "cpu_coeurs": cpu, "memoire_mo": mem,
            "charge_machine": charge, "fichier": trouves[-1]}


def lire_csv(chemin):
    if not os.path.exists(chemin):
        return []
    with open(chemin, newline="") as f:
        return list(csv.DictReader(f))


def ajouter(chemin, ligne):
    nouveau = not os.path.exists(chemin)
    with open(chemin, "a", newline="") as f:
        w = csv.DictWriter(f, CHAMPS)
        if nouveau:
            w.writeheader()
        w.writerow(ligne)


def aplatir(obj, prefixe=""):
    res = {}
    for c, v in obj.items():
        if isinstance(v, dict):
            res.update(aplatir(v, prefixe + c + "."))
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            res[prefixe + c] = v
    return res


def resumer(chemin, test=False):
    lignes = lire_csv(chemin)
    if not lignes:
        sys.exit(f"Aucun resultat dans {chemin}")
    out = ["Moyenne +/- ecart-type" + (" (essai court, a ne pas utiliser dans le rapport)" if test
                                        else ", essai 0 (rodage) exclu")]
    for typ in TYPES:
        for serie in SERIES:
            g = [l for l in lignes if l["type"] == typ and l["serie"] == serie
                 and (test or l["essai"] != "0")]
            if not g:
                continue
            out.append(f"\n== {typ} / {serie} ({len(g)} essais)")
            mesures = {}
            for l in g:
                d = aplatir(json.load(open(l["fichier"])))
                for c in ("cpu_coeurs", "memoire_mo"):
                    if l[c] != "":
                        d["agent " + c] = float(l[c])
                for c, v in d.items():
                    mesures.setdefault(c, []).append(v)
            for c, v in mesures.items():
                et = f"{statistics.stdev(v):.4g}" if len(v) > 1 else "?"
                out.append(f"  {c:<32} {statistics.mean(v):>10.4g} +/- {et}")
    texte = "\n".join(out) + "\n"
    print(texte)
    with open(os.path.splitext(chemin)[0] + "-resume.txt", "w") as f:
        f.write(texte)


def restaurer():
    print("Je rallume Tetragon et Falco...", flush=True)
    for nom in AGENTS:
        try:
            regler_agent(nom, True)
        except RuntimeError as e:
            print(f"  {nom} : {e}\n  Relance : python3 {sys.argv[0]} restaurer")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "complet"
    if mode not in ("complet", "test", "resume", "restaurer", "controle"):
        sys.exit(__doc__)
    if mode == "restaurer":
        return restaurer()
    if mode == "controle":
        return controler()
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    if not os.path.exists("benchmarks/scripts/run-k6.sh"):
        sys.exit("STOP : ce fichier doit etre dans benchmarks/scripts/, sur la branche d'Astou.")
    test = mode == "test"
    chemin = f"benchmarks/results/campagne-e2{'-test' if test else ''}.csv"
    if mode == "resume":
        return resumer(chemin)
    if test and os.path.exists(chemin):
        os.remove(chemin)
    verifier()
    series = ["falco-e2", "tetragon4r-e2"] if test else list(SERIES)
    nb, pause, suffixe = (1, 5, "-test") if test else (6, 45, "")
    faits = {(l["type"], l["serie"], int(l["essai"])) for l in lire_csv(chemin)}
    ok = False
    try:
        for serie in series:
            reste = [(t, i) for t in TYPES for i in range(nb) if (t, serie, i) not in faits]
            if not reste:
                continue
            print(f"[{time.strftime('%H:%M:%S')}] {serie} : preparation", flush=True)
            activer(SERIES[serie], pause)
            for typ, i in reste:
                for tentative in (1, 2):
                    try:
                        l = essai(typ, serie, SERIES[serie], i, suffixe)
                        break
                    except RuntimeError as e:
                        print(f"   essai rate : {e}", flush=True)
                        if tentative == 2:
                            raise
                        time.sleep(pause)
                ajouter(chemin, l)
                print(f"[{time.strftime('%H:%M:%S')}]   {typ} essai {i} ok   "
                      f"cpu={l['cpu_coeurs'] or '-'} mem={l['memoire_mo'] or '-'}", flush=True)
                time.sleep(pause)
        ok = True
    except KeyboardInterrupt:
        print("\nArret demande.")
    except Exception as e:
        print(f"\nERREUR ({type(e).__name__}) : {e}")
    finally:
        restaurer()
    if not ok:
        print("Les essais deja faits sont gardes : relance la meme commande pour reprendre.")
    if lire_csv(chemin):
        resumer(chemin, test)


if __name__ == "__main__":
    main()
