package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func charger(nom string, v any) error {
	b, e := os.ReadFile(nom)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func validerRapport(d, mode string) error {
	var r Rapport
	if e := charger(filepath.Join(d, "resultat.json"), &r); e != nil {
		return e
	}
	if !r.Essai || r.Mode != mode || r.Debut.IsZero() || !r.Fin.After(r.Debut) || len(r.Signaux) == 0 ||
		r.Lab.Modes["e3-ecriture"] != "TP_MODE_MONITOR_ONLY" {
		return fmt.Errorf("session invalide")
	}
	journal, e := os.ReadFile(filepath.Join(d, "journal.jsonl"))
	if e != nil {
		return e
	}
	lignes := strings.Split(strings.TrimSpace(string(journal)), "\n")
	if len(lignes) != len(r.Cas)+len(r.Signaux) {
		return fmt.Errorf("journal incomplet")
	}
	precedent := r.Debut
	for _, l := range lignes {
		var h struct{ Heure string }
		if json.Unmarshal([]byte(l), &h) != nil || h.Heure == "" {
			return fmt.Errorf("ligne invalide")
		}
	}
	contient := func(v any) bool {
		b, _ := json.Marshal(v)
		return strings.Contains("\n"+string(journal), "\n"+string(b)+"\n")
	}
	for _, c := range r.Cas {
		if !contient(c) || c.Attendu != c.Observe || c.Heure.Before(precedent) || c.Heure.After(r.Fin) {
			return fmt.Errorf("contrôle non vérifié : %s", c.Nom)
		}
		precedent = c.Heure
	}
	for _, s := range r.Signaux {
		if !contient(s) || s.UID != r.Lab.Ref.UID || s.Conteneur != r.Lab.Ref.Conteneur || s.Heure.Before(r.Debut) || s.Heure.After(r.Fin) {
			return fmt.Errorf("signal non attribuable")
		}
		if mode != "n2" && (s.Politique != "e3-ecriture" || s.Octets != 13 || s.Chemin != fichier || s.Action != "KPROBE_ACTION_POST") {
			return fmt.Errorf("écriture incohérente")
		}
	}
	if mode != "r6" && len(r.Signaux) != 1 {
		return fmt.Errorf("nombre de signaux inattendu")
	}
	s := r.Signaux[0]
	var attendus []string
	switch mode {
	case "n1":
		var m Message
		if e = charger(filepath.Join(d, "message.json"), &m); e != nil || m != message(s, r.Lab.Ref) || len(r.Lab.Modes) != 1 {
			return fmt.Errorf("message N1 incohérent")
		}
		attendus = []string{"13", "13", "HTTP 200", "refuse", "refuse"}
	case "n2":
		if r.Lab.Modes["e3-blocage"] != "TP_MODE_ENFORCE" || s.Action != "KPROBE_ACTION_SIGKILL" ||
			s.Politique != "e3-blocage" || s.Programme != "/lecteur" || s.Chemin != "/tmp/e3-blocage.txt" {
			return fmt.Errorf("signal N2 incohérent")
		}
		attendus = []string{"0/0/0", "0/-9/0", accessible}
	case "n3":
		attendus = []string{accessible, "13", coupe, accessible}
	case "n4":
		b, err := os.ReadFile(filepath.Join(d, "incident.json"))
		if err != nil {
			return err
		}
		hash, err := os.ReadFile(filepath.Join(d, "incident.sha256"))
		if err != nil || string(hash) != r.Empreinte+"  incident.json\n" {
			return fmt.Errorf("fichier d'empreinte incohérent")
		}
		if e = verifierPreuve(b, r.Empreinte, r.Lab.Ref, s); e != nil {
			return e
		}
		var preuve Preuve
		if json.Unmarshal(b, &preuve) != nil || len(r.Cas) != 5 || preuve.Capture.After(r.Cas[1].Heure) ||
			r.Nouvelle == nil || r.Nouvelle.UID == "" || r.Nouvelle.UID == r.Lab.Ref.UID || r.Nouvelle.Conteneur == r.Lab.Ref.Conteneur ||
			r.Nouvelle.Image != r.Lab.Ref.Image {
			return fmt.Errorf("preuve ou remplacement incohérent")
		}
		attendus = []string{"13", "SHA-256 OK", "acceptee", "UID renouvele", accessible}
	case "r6":
		tp, fp, err := bilan(r.Actions, r.Signaux)
		if err != nil || tp != 15 || fp != 0 {
			return fmt.Errorf("résultat R6 non reproduit")
		}
		attendus = []string{"15/15", "0/10", "25/25"}
	default:
		return fmt.Errorf("mode inconnu")
	}
	if len(attendus) != len(r.Cas) {
		return fmt.Errorf("contrôles manquants")
	}
	for i, v := range attendus {
		if r.Cas[i].Observe != v {
			return fmt.Errorf("contrôle %d différent", i+1)
		}
	}
	fmt.Printf("OK %s : %d controles, %d evenement(s) Tetragon\n", mode, len(r.Cas), len(r.Signaux))
	return nil
}
func verifier(rep string) error {
	for _, mode := range []string{"n1", "n2", "n3", "n4", "r6"} {
		if e := validerRapport(filepath.Join(rep, mode), mode); e != nil {
			return fmt.Errorf("%s : %w", mode, e)
		}
	}
	return nil
}
