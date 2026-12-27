package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests hors cluster. Les exemples positifs sont les acquisitions du laboratoire.
func acquisition(t *testing.T, mode string) Rapport {
	t.Helper()
	var r Rapport
	if err := charger(filepath.Join("preuves", mode, "resultat.json"), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFiltre(t *testing.T) {
	r := acquisition(t, "n1")
	ref := r.Lab.Ref
	s := r.Signaux[0]
	for _, tc := range []struct {
		nom   string
		modif func(*Brut)
		ok    bool
	}{
		{"ecriture", func(b *Brut) {}, true},
		{"hors_namespace", func(b *Brut) { b.K.Process.Pod.Namespace = "ailleurs" }, false},
		{"autre_pod", func(b *Brut) { b.K.Process.Pod.Name = temoin }, false},
		{"ancien_uid", func(b *Brut) { b.K.Process.Pod.UID = "ancien" }, false},
		{"autre_conteneur", func(b *Brut) { b.K.Process.Pod.Container.ID = "remplace" }, false},
		{"avant_ecoute", func(b *Brut) { b.Time = s.Heure.Add(-2 * time.Minute) }, false},
		{"perime", func(b *Brut) { b.Time = s.Heure.Add(-21 * time.Second) }, false},
		{"futur", func(b *Brut) { b.Time = s.Heure.Add(3 * time.Second) }, false},
		{"argument_absent", func(b *Brut) { b.K.Args = nil }, false},
		{"voisin", func(b *Brut) { b.K.Args[0].File.Path += ".bak" }, false},
		{"ecriture_vide", func(b *Brut) { b.K.Return.Octets = "0" }, false},
		{"ecriture_echouee", func(b *Brut) { b.K.Return.Octets = "-1" }, false},
		{"retour_absent", func(b *Brut) { b.K.Return.Octets = "" }, false},
		{"autre_sonde", func(b *Brut) { b.K.Function = "vfs_read" }, false},
		{"politique_inconnue", func(b *Brut) { b.K.Policy = "autre" }, false},
		{"action_inconnue", func(b *Brut) { b.K.Action = "autre" }, false},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			var b Brut
			if e := json.Unmarshal([]byte(`{"process_kprobe":{"args":[{"file_arg":{"path":"/tmp/e3-s6.lab/application.conf"}}],"return":{"long_arg":"13"}}}`), &b); e != nil {
				t.Fatal(e)
			}
			b.Time = s.Heure
			k := &b.K
			k.Policy = s.Politique
			k.Action = s.Action
			k.Function = s.Fonction
			k.Process.Binary = s.Programme
			p := &k.Process.Pod
			p.Namespace = ns
			p.Name = ref.Nom
			p.UID = ref.UID
			p.Container.ID = ref.Conteneur
			tc.modif(&b)
			res, ok := filtrer(b, ref, s.Heure.Add(-time.Minute), s.Heure)
			if ok != tc.ok || (ok && res != s) {
				t.Fatalf("signal %v, accepté %v", res, ok)
			}
		})
	}
}
func TestAlerte(t *testing.T) {
	for _, c := range []struct {
		nom   string
		code  int
		corps string
		ok    bool
	}{
		{"livre", 200, "ok", true}, {"indisponible", 503, "ok", false}, {"non_autorise", 403, "ok", false}, {"mauvais_accuse", 200, "refus", false},
	} {
		t.Run(c.nom, func(t *testing.T) {
			if (webhookLocal(Message{"controle"}, c.code, c.corps) == nil) != c.ok {
				t.Fatal("accusé incorrect")
			}
		})
	}
	t.Run("redirection", func(t *testing.T) {
		var total atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { total.Add(1); http.Redirect(w, r, "/suite", 307) }))
		defer srv.Close()
		if envoyer(clientHTTP(), srv.URL, Message{"test"}) == nil || total.Load() != 1 {
			t.Fatal("redirection suivie")
		}
	})
	t.Run("sans_secret", func(t *testing.T) {
		t.Setenv("E3_SLACK_WEBHOOK", "")
		r := Rapport{Dossier: t.TempDir()}
		if r.alerte(Signal{}, true) == nil {
			t.Fatal("secret manquant")
		}
	})
	t.Run("essai_local", func(t *testing.T) {
		if lancer("n1", t.TempDir(), true, true) == nil {
			t.Fatal("envoi externe accepté")
		}
	})
	t.Run("destination", func(t *testing.T) {
		for _, u := range []string{"http://hooks.slack.com/services/1/2/3", "https://example.org/services/1/2/3", "https://hooks.slack.com/services/1/2/3?x=1"} {
			if slackURL.MatchString(u) {
				t.Fatal("destination acceptée")
			}
		}
	})
}
func TestReseau(t *testing.T) {
	for _, tc := range []struct {
		nom   string
		modif func(*Objet)
		ok    bool
	}{
		{"deux_sens", func(o *Objet) {}, true},
		{"sortie_libre", func(o *Objet) { o.Spec.PolicyTypes = []string{"Ingress"} }, false},
		{"autorisation_entree", func(o *Objet) { o.Spec.Ingress = []any{"exception"} }, false},
		{"autorisation_sortie", func(o *Objet) { o.Spec.Egress = []any{"exception"} }, false},
		{"mauvais_selecteur", func(o *Objet) { delete(o.Spec.PodSelector.MatchLabels, "app") }, false},
		{"label_absent", func(o *Objet) { delete(o.Spec.PodSelector.MatchLabels, "quarantaine") }, false},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			var o Objet
			o.Spec.PodSelector.MatchLabels = map[string]string{"app": service, "quarantaine": "active"}
			o.Spec.PolicyTypes = []string{"Ingress", "Egress"}
			tc.modif(&o)
			if netOK(o) != tc.ok {
				t.Fatal("mauvaise décision de quarantaine")
			}
		})
	}
}
func TestPreuve(t *testing.T) {
	r := acquisition(t, "n4")
	b, e := os.ReadFile("preuves/n4/incident.json")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		nom   string
		modif func(*Preuve)
		ok    bool
	}{
		{"valide", func(p *Preuve) {}, true},
		{"autre_uid", func(p *Preuve) { p.Identite.UID = "remplace" }, false},
		{"autre_evenement", func(p *Preuve) { p.Evenement.Octets++ }, false},
		{"date_anterieure", func(p *Preuve) { p.Capture = p.Evenement.Heure.Add(-time.Second) }, false},
		{"journal_absent", func(p *Preuve) { p.LogFiltre = "" }, false},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			var p Preuve
			if e := json.Unmarshal(b, &p); e != nil {
				t.Fatal(e)
			}
			tc.modif(&p)
			v, e := json.Marshal(p)
			if e != nil {
				t.Fatal(e)
			}
			if (verifierPreuve(v, somme(v), r.Lab.Ref, r.Signaux[0]) == nil) != tc.ok {
				t.Fatal("preuve mal évaluée")
			}
		})
	}
	t.Run("alteration", func(t *testing.T) {
		if verifierPreuve(append(b, 'x'), r.Empreinte, r.Lab.Ref, r.Signaux[0]) == nil {
			t.Fatal("preuve altérée acceptée")
		}
	})
	t.Run("non_ecrasement", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "incident.json")
		if ecrireJSON(f, 1) != nil || ecrireJSON(f, 2) == nil {
			t.Fatal("preuve écrasée")
		}
	})
	t.Run("uid_obligatoire", func(t *testing.T) {
		var opts struct{ Preconditions struct{ UID string } }
		if json.Unmarshal([]byte(optionsSuppression(r.Lab.Ref.UID)), &opts) != nil || opts.Preconditions.UID != r.Lab.Ref.UID || opts.Preconditions.UID == "" {
			t.Fatal("précondition UID absente")
		}
	})
}
func TestR6(t *testing.T) {
	for _, tc := range []struct {
		nom    string
		modif  func(*Rapport)
		tp, fp int
		ok     bool
	}{
		{"lot", func(r *Rapport) {}, 15, 0, true},
		{"doublon", func(r *Rapport) { r.Signaux = append(r.Signaux, r.Signaux[0]) }, 15, 0, true},
		{"lecture_signalee", func(r *Rapport) { s := r.Signaux[0]; s.Heure = r.Actions[1].Debut; r.Signaux = append(r.Signaux, s) }, 15, 1, true},
		{"manquant", func(r *Rapport) { r.Signaux = r.Signaux[1:] }, 14, 0, true},
		{"contenu_modifie", func(r *Rapport) { r.Actions[1].SHA256 = "autre" }, 0, 0, false},
		{"lot_incomplet", func(r *Rapport) { r.Actions = r.Actions[1:] }, 0, 0, false},
		{"hors_fenetre", func(r *Rapport) { r.Signaux[0].Heure = r.Actions[0].Debut.Add(-time.Minute) }, 0, 0, false},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			r := acquisition(t, "r6")
			tc.modif(&r)
			tp, fp, e := bilan(r.Actions, r.Signaux)
			if tp != tc.tp || fp != tc.fp || (e == nil) != tc.ok {
				t.Fatal(tp, fp, e)
			}
		})
	}
}
func TestDossiers(t *testing.T) {
	for _, mode := range []string{"n1", "n2", "n3", "n4", "r6"} {
		t.Run(mode, func(t *testing.T) {
			if e := validerRapport(filepath.Join("preuves", mode), mode); e != nil {
				t.Fatal(e)
			}
		})
	}
	t.Run("journal_tronque", func(t *testing.T) {
		d := t.TempDir()
		for _, nom := range []string{"resultat.json", "journal.jsonl", "message.json"} {
			b, e := os.ReadFile(filepath.Join("preuves/n1", nom))
			if e != nil {
				t.Fatal(e)
			}
			if nom == "journal.jsonl" {
				b = []byte(strings.SplitN(string(b), "\n", 2)[1])
			}
			if e = os.WriteFile(filepath.Join(d, nom), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
		if validerRapport(d, "n1") == nil {
			t.Fatal("journal incomplet accepté")
		}
	})
}
