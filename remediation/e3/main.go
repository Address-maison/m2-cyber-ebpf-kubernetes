// Intervention bornée sur une cible de laboratoire. Par défaut : journal uniquement.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Action struct {
	Tour       int
	Operation  string
	Debut, Fin time.Time
	SHA256     string
}

func bilan(actions []Action, events []Signal) (int, int, error) {
	sequence := []string{"initialisation", "lecture", "modification", "voisin", "restauration"}
	if len(actions) != 25 || len(events) == 0 {
		return 0, 0, fmt.Errorf("lot incomplet")
	}
	for i, a := range actions {
		valeur := choisir(i%5 == 2 || i%5 == 3, "vert", "bleu")
		if a.Operation != sequence[i%5] || a.Tour != i/5+1 || a.SHA256 != somme([]byte("couleur="+valeur+"\n")) ||
			a.Fin.Before(a.Debut) || (i > 0 && a.Debut.Sub(actions[i-1].Fin) <= 100*time.Millisecond) {
			return 0, 0, fmt.Errorf("opération %d invalide", i+1)
		}
	}
	vus := map[int]bool{}
	for _, s := range events {
		index := -1
		for i, a := range actions {
			if !s.Heure.Before(a.Debut.Add(-50*time.Millisecond)) && !s.Heure.After(a.Fin.Add(50*time.Millisecond)) {
				index = i
			}
		}
		if index < 0 || s.Politique != "e3-ecriture" || s.Chemin != fichier || s.Octets <= 0 {
			return 0, 0, fmt.Errorf("événement R6 non attribuable")
		}
		vus[index] = true
	}
	var tp, fp int
	for i := range vus {
		if i%5 == 1 || i%5 == 3 {
			fp++
		} else {
			tp++
		}
	}
	return tp, fp, nil
}
func (r *Rapport) lot(f *Flux) error {
	brut, e := execPod(r.Lab.Ref.Nom, "r6")
	if e != nil {
		return e
	}
	for _, ligne := range strings.Split(brut, "\n") {
		var a Action
		if e = json.Unmarshal([]byte(ligne), &a); e != nil {
			return e
		}
		r.Actions = append(r.Actions, a)
	}
	r.Signaux, e = f.collecter(3 * time.Second)
	if e != nil {
		return e
	}
	tp, fp, e := bilan(r.Actions, r.Signaux)
	if e != nil {
		return e
	}
	for _, s := range r.Signaux {
		if e = r.trace(s); e != nil {
			return e
		}
	}
	if e = r.verdict("R6 ecritures detectees", "15/15", fmt.Sprintf("%d/15", tp)); e != nil {
		return e
	}
	if e = r.verdict("R6 faux positifs", "0/10", fmt.Sprintf("%d/10", fp)); e != nil {
		return e
	}
	return r.verdict("Etats controles par empreinte", "25/25", fmt.Sprintf("%d/25", len(r.Actions)))
}

func (r *Rapport) traiter(slack bool) error {
	ref := r.Lab.Ref
	if r.Essai && r.Mode == "n3" {
		if e := r.testerReseau("Avant isolement", ref, accessible); e != nil {
			return e
		}
	}
	f, e := ouvrir(r.Lab)
	if e != nil {
		return e
	}
	defer f.fermer()
	fmt.Println("Ecoute Tetragon :", r.Mode, "|", ref.Nom)
	if r.Mode == "r6" {
		return r.lot(f)
	}
	delai := 5 * time.Minute
	if r.Essai {
		delai = 15 * time.Second
		if r.Mode == "n2" {
			for _, pod := range []string{temoin, ref.Nom} {
				sortie, err := execPod(pod, "blocage")
				if err != nil {
					return err
				}
				attendu := choisir(pod == temoin, "0/0/0", "0/-9/0")
				if err = r.verdict("Lectures "+pod, attendu, strings.Join(strings.Fields(sortie), "/")); err != nil {
					return err
				}
			}
		} else {
			if r.Mode == "n1" {
				taille, err := execPod(temoin, "signal")
				if err != nil {
					return err
				}
				if e = r.verdict("Ecriture dans le pod temoin", "13", taille); e != nil {
					return e
				}
			}
			sortie, err := execPod(ref.Nom, "signal")
			if err != nil {
				return err
			}
			if err = r.verdict("Ecriture cible", "13", sortie); err != nil {
				return err
			}
		}
	}
	s, e := f.suivant(delai)
	if e != nil {
		return e
	}
	if (r.Mode == "n2") != (s.Politique == "e3-blocage") {
		return fmt.Errorf("politique inattendue")
	}
	if r.Essai && r.Mode != "n2" && s.Octets != 13 {
		return fmt.Errorf("nombre d'octets inattendu")
	}
	r.Signaux = []Signal{s}
	if e = r.trace(s); e != nil {
		return e
	}
	fmt.Println("Signal :", s.Politique, s.Action)
	if _, _, e = courant(&ref); e != nil {
		return e
	}
	switch r.Mode {
	case "n1":
		return r.alerte(s, slack)
	case "n2":
		if r.Essai {
			return r.testerReseau("Service cible et temoin", ref, accessible)
		}
		return nil
	case "n3":
		return r.isoler()
	case "n4":
		return r.remplacer(s)
	}
	return fmt.Errorf("mode inconnu")
}
func lancer(mode, dossier string, essai, slack bool) error {
	if slack && (essai || mode != "n1") {
		return fmt.Errorf("envoi externe réservé à la veille N1 explicite")
	}
	if mode == "verifier" {
		return verifier(dossier)
	}
	if mode == "liberer" {
		var r Rapport
		if e := charger(filepath.Join(dossier, "resultat.json"), &r); e != nil {
			return e
		}
		if r.Mode != "n3" || r.Essai {
			return fmt.Errorf("session de quarantaine active requise")
		}
		lab, e := prevol(mode)
		if e != nil {
			return e
		}
		if r.Lab.Ref != lab.Ref {
			return fmt.Errorf("la cible du journal a changé")
		}
		return changer(r.Lab.Ref, false)
	}
	if mode != "n1" && mode != "n2" && mode != "n3" && mode != "n4" && mode != "r6" {
		return fmt.Errorf("mode non pris en charge")
	}
	if mode == "r6" && !essai {
		return fmt.Errorf("lot R6 réservé au mode -essai")
	}
	lab, e := prevol(mode)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(dossier), 0700); e != nil {
		return e
	}
	if e = os.Mkdir(dossier, 0700); e != nil {
		return fmt.Errorf("choisir un dossier neuf : %w", e)
	}
	r := Rapport{Mode: mode, Debut: utc(), Lab: lab, Essai: essai, Dossier: dossier}
	if e = r.traiter(slack); e != nil {
		_ = r.trace(map[string]any{"Heure": utc(), "Etat": "interrompu", "Cause": e.Error()})
		return e
	}
	r.Fin = utc()
	return ecrireJSON(filepath.Join(dossier, "resultat.json"), r)
}
func main() {
	mode := flag.String("mode", "n1", "n1, n2, n3, n4, r6, liberer ou verifier")
	essai := flag.Bool("essai", false, "déclencher les témoins locaux et contrôler le résultat")
	slack := flag.Bool("slack", false, "notification externe en veille N1 uniquement")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "Usage : e3 -mode n1 -essai DOSSIER")
		os.Exit(2)
	}
	if e := lancer(*mode, flag.Arg(0), *essai, *slack); e != nil {
		fmt.Fprintln(os.Stderr, "Arrêt :", e)
		os.Exit(1)
	}
}
