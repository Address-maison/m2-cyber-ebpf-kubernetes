package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// Lancer le témoin dans le binaire de test permet de vérifier ses codes de sortie.
// Ces essais s'arrêtent avant tout accès au réseau ou aux fichiers du pod.
func TestEntreesRefusees(t *testing.T) {
	if os.Getenv("E3_TEST_TEMOIN") == "1" {
		os.Args = os.Args[3:]
		main()
		return
	}
	for _, cas := range []struct {
		nom  string
		args []string
	}{
		{"sans_commande", nil},
		{"mode_inconnu", []string{"inconnu"}},
		{"lecture_non_prevue", []string{"lecture", "autre"}},
		{"ip_invalide", []string{"http", "adresse-invalide"}},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestEntreesRefusees$", "--", "temoin"}, cas.args...)...)
			cmd.Env = append(os.Environ(), "E3_TEST_TEMOIN=1")
			var e *exec.ExitError
			if !errors.As(cmd.Run(), &e) || e.ExitCode() != 2 {
				t.Fatal("code de refus attendu 2")
			}
		})
	}
}
