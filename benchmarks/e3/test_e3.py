import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from client import percentile
from mesure import resources
from synthese import summary


class Mesures(unittest.TestCase):
    def test_percentile(self):
        self.assertEqual(percentile(list(range(1, 21)), .95), 19)
        self.assertEqual(percentile([1, 2, 3], .99), 3)

    def test_cpu_memoire(self):
        t = datetime.now(timezone.utc)
        k = ("agent", "worker")
        a = {k: (t, 0, 2**20)}
        b = {k: (t + timedelta(seconds=2), 500_000_000, 3 * 2**20)}
        self.assertEqual(resources(a, b)["agent_mcpu"], 250)
        self.assertEqual(resources(a, b)["agent_mib"], 2)
        with self.assertRaises(RuntimeError):
            resources(a, a)
        with self.assertRaises(RuntimeError):
            resources(a, {})

    def test_synthese_publiee(self):
        folder = Path(__file__).resolve().parents[2] / "docs/e3/resultats"
        self.assertEqual(summary(folder), (folder / "synthese.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
