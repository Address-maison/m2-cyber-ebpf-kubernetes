"""Vérifications sans cluster. Les appels qui modifieraient un pod sont neutralisés."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import time
import json
import shutil
import moteur as m
from reagir import notifier_local
from verifier import verifier, lire
from mesurer_r6 import bilan

PREUVES = Path(__file__).parent / "preuves"


class Reponse(unittest.TestCase):
    def setUp(self):
        self.ref = lire(PREUVES/"n4/contexte.json")["identite"]
        self.pod = dict(namespace=m.NS,name=self.ref["pod"],uid=self.ref["uid"],
                        container={"id":self.ref["conteneur"]})
        self.k = dict(policy_name="e3-ecriture",function_name="vfs_write",action="KPROBE_ACTION_POST",
                      args=[{"file_arg":{"path":m.CHEMIN}}],process=dict(pod=self.pod,binary="/usr/bin/test"))
        self.k["return"] = {"long_arg":"13"}
        self.event = {"time":m.maintenant().split("+")[0]+"000Z","process_kprobe":self.k}

    def signal(self):
        return m.valider(self.event,self.ref,time.time()-5)

    def test_event_et_notification_locale(self):
        event = self.signal()
        self.assertEqual(event["octets"],13)
        self.assertIn(self.ref["pod"],notifier_local(event)["text"])

    def test_autre_namespace(self):
        self.pod["namespace"] = "demo"
        self.assertIsNone(self.signal())

    def test_meme_nom_nouvel_uid(self):
        self.pod["uid"] = "remplace"
        self.assertIsNone(self.signal())

    def test_conteneur_remplace(self):
        self.pod["container"]["id"] = "remplace"
        self.assertIsNone(self.signal())

    def test_ancien(self):
        self.event["time"] = "2024-01-01T01:02:03.123456789Z"
        self.assertIsNone(self.signal())

    def test_incomplet(self):
        self.k.pop("args")
        self.assertIsNone(self.signal())

    def test_ecriture_nulle_ou_refusee(self):
        for valeur in ("0","-13"):
            self.k["return"]["long_arg"] = valeur
            self.assertIsNone(self.signal())

    def test_autre_fichier(self):
        self.k["args"][0]["file_arg"]["path"] += ".bak"
        self.assertIsNone(self.signal())

    def test_webhook_externe_invalide(self):
        with self.assertRaises(RuntimeError):
            m.notifier(self.signal(),url="http://example.invalid/")

    def test_preuve_alteree_bloque_suppression(self):
        with tempfile.TemporaryDirectory() as d, patch.object(m,"kub") as kub:
            zone = Path(d)/"preuve"
            shutil.copytree(PREUVES/"n4/avant-suppression",zone)
            (zone/"incident.json").write_text("{}")
            with self.assertRaisesRegex(RuntimeError,"modifiée"):
                m.remplacer(zone,self.ref)
            kub.assert_not_called()

    def test_suppression_avec_condition_uid(self):
        nouveau = dict(self.ref,uid="nouveau")
        pod = {"metadata":{"uid":"nouveau"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}
        with patch.object(m,"courant",return_value=(pod,nouveau)), patch.object(m,"kub") as kub, \
             patch.object(m,"objet",return_value={"items":[pod]}):
            m.remplacer(PREUVES/"n4/avant-suppression",self.ref)
            self.assertEqual(kub.call_count,1)
            self.assertEqual(json.loads(kub.call_args.kwargs["entree"])["preconditions"],{"uid":self.ref["uid"]})

    def test_dedoublonner(self):
        lot = lire(PREUVES/"r6.json")
        self.assertEqual(bilan(lot["actions"],lot["evenements"]*2),lot["bilan"])

    def test_preuves_publiees(self):
        with patch("builtins.print"):
            verifier(PREUVES)


if __name__ == "__main__":
    unittest.main()
