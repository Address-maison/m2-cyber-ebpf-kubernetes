#!/usr/bin/env python3
"""Mesure des signaux du laboratoire, sans privilège dans le pod de test."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess as sp
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
POLICIES = sorted((ROOT / "tetragon/policies").glob("scenario-[1-6]-*.yaml"))
NAMES = {next(x.split(": ", 1)[1] for x in p.read_text().splitlines() if x.startswith("  name: ")):
         "R" + p.name.split("-")[1] for p in POLICIES}
NS = "demo"
POD = "temoin-regles-e3"
CTX = "kind-securite-ebpf"
DELTA = 50_000_000  # 50 ms de marge horloge. Les actions sont séparées d'au moins 300 ms.


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def kub(*args, source=None):
    cmd = ["kubectl", "--context", CTX, *args]
    return sp.check_output(cmd, timeout=90, text=True, input=source).strip()


def objects(ns, label):
    return json.loads(kub("-n", ns, "get", "pod", "-l", label, "-o", "json"))["items"]


def unique(pods, node=None):
    ready = [p for p in pods if (node is None or p["spec"]["nodeName"] == node)
             and any(c["type"] == "Ready" and c["status"] == "True"
                     for c in p["status"]["conditions"])]
    require(len(ready) == 1, "Il faut un pod prêt par rôle et par nœud")
    return ready[0]


def stamp(t):
    base, _, fraction = t.rstrip("Z").partition(".")
    dt = datetime.fromisoformat(base).replace(tzinfo=timezone.utc)
    return int(dt.timestamp()) * 10**9 + int((fraction + "000000000")[:9])


def rows(s):
    return [json.loads(x) for x in s.splitlines() if x.startswith("{")]


def save(folder, name, data):
    text = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in data)
    (folder / name).write_text(text, encoding="utf-8")


def filtrer_tetra(event):
    k = event.get("process_kprobe", {})
    name = k.get("policy_name")
    if name not in NAMES:
        return
    proc = k["process"]
    pod = proc.get("pod", {})
    arg = (k.get("args") or [{}])[0]
    target = arg.get("string_arg") or arg.get("file_arg", {}).get("path", "")
    return dict(time=event["time"], regle=NAMES[name], policy_name=name,
                namespace=pod.get("namespace"), pod=pod.get("name"),
                image=pod.get("container", {}).get("image", {}).get("name"),
                processus=proc["binary"], parent=k.get("parent", {}).get("binary"),
                fonction=k["function_name"], cible=target, retour=k.get("return"))


def filtrer_falco(event):
    rule = event.get("rule", "")
    if not rule.startswith("E3 R"):
        return
    f = event["output_fields"]
    return dict(time=event["time"], regle=rule.split()[1], rule=rule,
                namespace=f.get("k8s.ns.name"), pod=f.get("k8s.pod.name"),
                image=f.get("container.image.repository"), processus=f.get("proc.exepath"),
                parent=f.get("proc.pname"), cible=f.get("fd.name", f.get("proc.exepath")))


def analyser(actions, traces):
    require(len(actions) == 33 and len({a["id"] for a in actions}) == 33, "Lot incomplet")
    par_id = {a["id"]: a for a in actions}
    for a, b in zip(actions, actions[1:]):
        require(a["fin_ns"] + 2 * DELTA < b["debut_ns"], "Fenêtres superposées")
    for tour in range(1, 4):
        for cas, couleur in (("creation", "bleu"), ("modification", "vert"), ("restauration", "bleu")):
            v = par_id[f"{tour}-{cas}"]["resultat"]
            ref = ("couleur=" + couleur + "\n").encode()
            require(hashlib.sha256(ref).hexdigest() == v["sha256"], "Empreinte invalide")
        require(par_id[f"{tour}-http"]["resultat"]["statut"] == 200, "HTTP indisponible")
    scores = []
    for moteur, events in traces.items():
        seen = {n: set() for n in NAMES.values()}
        for e in events:
            t = stamp(e["time"])
            slots = [a for a in actions if a["debut_ns"] - DELTA <= t <= a["fin_ns"] + DELTA]
            require(len(slots) == 1, "Alerte hors intervalle ou ambiguë")
            a = slots[0]
            require(e["namespace"] == NS and e["pod"] == a["pod"], "Contexte incohérent")
            require(e.get("essai", a["id"]) == a["id"], "Attribution incohérente")
            e["essai"] = a["id"]
            if e["regle"] == a["signal"] == "R5":
                require(e["cible"] == "/usr/bin/" + a["id"].split("-")[1], "Chemin R5 incohérent")
            if e["regle"] == a["signal"] == "R6":
                require(e["cible"] == a["resultat"]["chemin"], "Chemin R6 incohérent")
                if moteur == "Tetragon":
                    require(int(e["retour"]["long_arg"]) == a["resultat"]["octets"], "Écriture incomplète")
            seen[e["regle"]].add(a["id"])
        for n, ids in sorted(seen.items()):
            attendus = {a["id"] for a in actions if a["signal"] == n}
            tp = len(ids & attendus)
            fp = len(ids - attendus)
            neg = len(actions) - len(attendus)
            scores.append(dict(moteur=moteur, regle=n, positifs=len(attendus), detectes=tp,
                               manques=len(attendus)-tp, temoins=neg, faux_positifs=fp,
                               taux_signal_pct=round(tp*100/len(attendus), 2) if attendus else "ND",
                               taux_fp_pct=round(fp*100/neg, 2)))
    return scores


def capturer(folder):
    require(sp.check_output(["kubectl", "config", "current-context"], text=True).strip() == CTX,
            "Contexte de laboratoire requis")
    test = unique(objects(NS, "app=temoin-regles-e3"))
    node = test["spec"]["nodeName"]
    app = unique(objects(NS, "app=vuln-app"), node)["metadata"]["name"]
    tg = unique(objects("kube-system", "app.kubernetes.io/name=tetragon"), node)["metadata"]["name"]
    falco = unique(objects("falco", "app.kubernetes.io/instance=comparaison-e3"), node)["metadata"]["name"]
    spec = test["spec"]
    require(test["metadata"]["name"] == POD and spec["securityContext"]["runAsUser"] == 10001
            and not spec["containers"][0]["securityContext"].get("privileged")
            and not any("hostPath" in v for v in spec.get("volumes", [])), "Pod témoin inattendu")
    base = ["-n", "kube-system", "exec", tg, "-c", "tetragon", "--", "tetra"]
    etat = json.loads(kub(*base, "tracingpolicy", "list", "-o", "json"))["policies"]
    chargees = [p for p in etat if p["namespace"] == NS and p["name"] in NAMES]
    require(len(chargees) == 6 and all(p["enabled"] and p["mode"] == "TP_MODE_MONITOR_ONLY"
            and all(h["state"] == "STATUS_LOADED" for h in p["hook_statuses"]) for p in chargees),
            "Les six politiques doivent être actives en observation")
    print("6 politiques Tetragon actives, observation seule", flush=True)
    env = dict(contexte=CTX, noeud=node, application=app, temoin=POD, tetragon=tg, falco=falco,
               version=kub(*base, "version"), politiques=[dict(nom=p["name"], mode=p["mode"],
               sondes=[h["hook_description"] for h in p["hook_statuses"]]) for p in chargees])
    source = Path(__file__).with_name("activite.py").read_text()
    actions = []
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as flux:
        proc = sp.Popen(["kubectl", "--context", CTX, *base, "getevents", "-o", "json",
                         "--namespace", NS, "--event-types", "PROCESS_KPROBE"], stdout=flux)
        try:
            time.sleep(5)
            require(proc.poll() is None, "Flux Tetragon indisponible")
            for pod, role in [(POD, "temoin"), (app, "http")]:
                sortie = kub("-n", NS, "exec", "-i", pod, "--", "python", "-I", "-B", "-", role, source=source)
                actions.extend(dict(a, pod=pod) for a in rows(sortie))
            time.sleep(6)
            require(proc.poll() is None, "Interruption de la collecte")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)
        flux.seek(0)
        evts = rows(flux.read())
    journal = kub("-n", "falco", "logs", falco, "-c", "falco")
    env["demarrage_falco"] = [s for s in journal.splitlines() if any(
        tag in s for tag in ("Falco version:", "schema validation: ok", "Opening 'syscall'"))]
    require(any("modern BPF" in s for s in env["demarrage_falco"]), "Sonde Falco non vérifiée")
    require(len(actions) == 33, "Lot incomplet")
    traces = {}
    for nom, donnees, filtre in [("Tetragon", evts, filtrer_tetra), ("Falco", rows(journal), filtrer_falco)]:
        traces[nom] = [e for x in donnees if (e := filtre(x)) and e["namespace"] == NS
                       and e["pod"] in (POD, app) and actions[0]["debut_ns"] - DELTA <=
                       stamp(e["time"]) <= actions[-1]["fin_ns"] + DELTA]
        require(traces[nom], "Aucun événement pour " + nom + ", vérifier la collecte")
    scores = analyser(actions, traces)
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "environnement.json").write_text(json.dumps(env, ensure_ascii=False, indent=2) + "\n")
    save(folder, "actions.jsonl", actions)
    for moteur, data in traces.items():
        save(folder, moteur.lower() + ".jsonl", data)
    with (folder / "resultats.csv").open("w", newline="") as out:
        w = csv.DictWriter(out, fieldnames=scores[0], lineterminator="\n")
        w.writeheader()
        w.writerows(scores)
    return scores


def relire(folder):
    data = {n: rows((folder / (n.lower() + ".jsonl")).read_text()) for n in ("Tetragon", "Falco")}
    scores = analyser(rows((folder / "actions.jsonl").read_text()), data)
    with (folder / "resultats.csv").open() as f:
        require(list(csv.DictReader(f)) == [{k: str(v) for k, v in x.items()} for x in scores],
                "CSV différent du résultat recalculé")
    return scores


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dossier", type=Path)
    parser.add_argument("--relire", action="store_true", help="Vérifier le CSV sans lancer de test")
    args = parser.parse_args()
    res = relire(args.dossier) if args.relire else capturer(args.dossier)
    print("Moteur     Regle  Signal       FP/temoins")
    for x in res:
        cible = f"{x['detectes']}/{x['positifs']}" if x["positifs"] else "ND"
        print(f"{x['moteur']:10} {x['regle']:6} {cible:12} {x['faux_positifs']}/{x['temoins']}")
    print("33 actions. R5 = lancements, aucune evasion testee.")
