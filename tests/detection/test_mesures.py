"""Tests hors cluster pour les compteurs, les preuves et leur attribution."""
import json
import unittest

from mesurer import ROOT, analyser, relire

DOSSIER = ROOT / "docs/regles/preuves/detection-e3"


def lire(nom):
    return [json.loads(x) for x in (DOSSIER / (nom + ".jsonl")).read_text().splitlines()]


class Mesures(unittest.TestCase):
    def setUp(self):
        self.actions = lire("actions")
        self.traces = lire("tetragon")

    def test_tableau_reproductible(self):
        initial = relire(DOSSIER)
        self.assertEqual(len(initial), 6)
        self.assertEqual(initial, relire(DOSSIER / "repetition"))

    def test_politique_incoherente(self):
        self.traces[0]["policy_name"] = "inconnue"
        with self.assertRaisesRegex(RuntimeError, "Politique"):
            analyser(self.actions, self.traces)

    def test_retour_ecriture(self):
        e = next(e for e in self.traces if e["regle"] == "R6")
        e["retour"]["long_arg"] = "0"
        with self.assertRaisesRegex(RuntimeError, "Écriture"):
            analyser(self.actions, self.traces)

    def test_une_alerte_double_compte_une_fois(self):
        avant = analyser(self.actions, self.traces)
        self.traces.append(self.traces[0])
        self.assertEqual(avant, analyser(self.actions, self.traces))

    def test_manque_compte_et_nd(self):
        sans = analyser(self.actions, [])
        d = {s["regle"]: s for s in sans}
        self.assertEqual(d["R6"]["manques"], 9)
        self.assertEqual(d["R5"]["manques"], 6)
        self.assertEqual(d["R1"]["taux_signal_pct"], "ND")

    def test_autre_pod_refuse(self):
        self.traces[0]["pod"] = "inconnu"
        with self.assertRaisesRegex(RuntimeError, "Contexte"):
            analyser(self.actions, self.traces)

    def test_empreinte_modifiee(self):
        next(a for a in self.actions if a["id"] == "1-restauration")["resultat"]["sha256"] = ""
        with self.assertRaisesRegex(RuntimeError, "Empreinte"):
            analyser(self.actions, self.traces)

    def test_hors_fenetre_refuse(self):
        self.traces[0]["time"] = "2001-01-01T00:00:00Z"
        with self.assertRaisesRegex(RuntimeError, "intervalle"):
            analyser(self.actions, self.traces)

    def test_script_ordinaire_signale(self):
        scores = analyser(self.actions, self.traces)
        self.assertEqual([x["faux_positifs"] for x in scores if x["regle"] == "R1"], [3])


if __name__ == "__main__":
    unittest.main()
