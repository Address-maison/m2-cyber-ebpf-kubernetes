package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func utc() time.Time        { return time.Now().UTC() }
func somme(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func ecrireJSON(chemin string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(chemin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(append(b, '\n')); e == nil {
		e = f.Sync()
	}
	fermeture := f.Close()
	if e == nil {
		e = fermeture
	}
	return e
}

type Cas struct {
	Heure                 time.Time
	Nom, Attendu, Observe string
}
type Rapport struct {
	Mode       string
	Essai      bool
	Debut, Fin time.Time
	Lab        Cluster
	Signaux    []Signal
	Actions    []Action `json:",omitempty"`
	Cas        []Cas
	Nouvelle   *Cible `json:",omitempty"`
	Dossier    string `json:"-"`
	Empreinte  string `json:",omitempty"`
}

func (r *Rapport) verdict(nom, attendu, observe string) error {
	c := Cas{utc(), nom, attendu, observe}
	if err := r.trace(c); err != nil {
		return err
	}
	r.Cas = append(r.Cas, c)
	if attendu != observe {
		return fmt.Errorf("%s : attendu %q, observé %q", nom, attendu, observe)
	}
	fmt.Printf("OK  %-34s %s\n", nom, observe)
	return nil
}
func (r *Rapport) trace(v any) error {
	f, e := os.OpenFile(filepath.Join(r.Dossier, "journal.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		return e
	}
	e = json.NewEncoder(f).Encode(v)
	if e == nil {
		e = f.Sync()
	}
	e2 := f.Close()
	if e == nil {
		e = e2
	}
	return e
}

type Message struct {
	Text string `json:"text"`
}

func message(s Signal, ref Cible) Message {
	return Message{fmt.Sprintf("E3 | %s | %s | %s | %d octets", ns, ref.Nom, s.Politique, s.Octets)}
}

var slackURL = regexp.MustCompile("^https://hooks[.]slack[.]com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")

func envoyer(client *http.Client, adresse string, msg Message) error {
	data, _ := json.Marshal(msg)
	reponse, e := client.Post(adresse, "application/json", bytes.NewReader(data))
	if e != nil {
		return fmt.Errorf("transport du webhook indisponible")
	}
	defer reponse.Body.Close()
	b, e := io.ReadAll(io.LimitReader(reponse.Body, 32))
	if e != nil || reponse.StatusCode != 200 || strings.TrimSpace(string(b)) != "ok" {
		return fmt.Errorf("accusé de réception invalide")
	}
	return nil
}
func clientHTTP() *http.Client {
	return &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func webhookLocal(msg Message, statut int, reponse string) error {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var recu Message
		if req.Method != "POST" || req.Header.Get("Content-Type") != "application/json" || json.NewDecoder(req.Body).Decode(&recu) != nil || recu != msg {
			http.Error(w, "format", 400)
			return
		}
		w.WriteHeader(statut)
		fmt.Fprint(w, reponse)
	}))
	defer srv.Close()
	return envoyer(clientHTTP(), srv.URL, msg)
}
func (r *Rapport) alerte(s Signal, slack bool) error {
	msg := message(s, r.Lab.Ref)
	if e := ecrireJSON(filepath.Join(r.Dossier, "message.json"), msg); e != nil {
		return e
	}
	if slack {
		addr := os.Getenv("E3_SLACK_WEBHOOK")
		if !slackURL.MatchString(addr) {
			return fmt.Errorf("webhook Slack absent ou non autorisé")
		}
		if e := envoyer(clientHTTP(), addr, msg); e != nil {
			return e
		}
		return r.verdict("Slack externe", "HTTP 200", "HTTP 200")
	}
	if !r.Essai {
		return nil
	}
	if e := webhookLocal(msg, 200, "ok"); e != nil {
		return e
	}
	if e := r.verdict("POST local et corps JSON", "HTTP 200", "HTTP 200"); e != nil {
		return e
	}
	for _, v := range []struct {
		code  int
		corps string
		nom   string
	}{{503, "indisponible", "Erreur HTTP 503"}, {200, "invalide", "Accuse HTTP 200 invalide"}} {
		err := webhookLocal(msg, v.code, v.corps)
		if e := r.verdict(v.nom, "refuse", choisir(err != nil, "refuse", "accepte")); e != nil {
			return e
		}
	}
	return nil
}
func choisir(ok bool, oui, non string) string {
	if ok {
		return oui
	}
	return non
}

const accessible = "200/200/200"
const coupe = "expiration/expiration/200"

func (r *Rapport) testerReseau(nom string, ref Cible, attendu string) error {
	valeur, e := reseau(ref)
	if e != nil {
		return e
	}
	return r.verdict(nom, attendu, valeur)
}
func (r *Rapport) isoler() (err error) {
	ref := r.Lab.Ref
	if e := changer(ref, true); e != nil {
		return e
	}
	if !r.Essai {
		return r.verdict("Label de quarantaine", "actif", "actif")
	}
	// Une erreur de test doit aussi déclencher une tentative de restauration.
	defer func() {
		if e := changer(ref, false); e != nil {
			err = fmt.Errorf("vérifier le label manuellement : %w", e)
			return
		}
		time.Sleep(2 * time.Second)
		if e := r.testerReseau("Apres levee", ref, accessible); e != nil {
			err = e
		}
	}()
	time.Sleep(2 * time.Second)
	return r.testerReseau("Pendant isolement", ref, coupe)
}

type Preuve struct {
	Capture   time.Time
	Identite  Cible
	Evenement Signal
	LogFiltre string
}

func verifierPreuve(b []byte, empreinte string, ref Cible, s Signal) error {
	if somme(b) != empreinte {
		return fmt.Errorf("empreinte différente")
	}
	var p Preuve
	if json.Unmarshal(b, &p) != nil || p.Identite != ref || p.Evenement != s || p.Capture.Before(s.Heure) ||
		p.LogFiltre != "Service E3 pret" || s.UID != ref.UID || s.Conteneur != ref.Conteneur ||
		s.Politique != "e3-ecriture" || s.Chemin != fichier || s.Octets <= 0 {
		return fmt.Errorf("preuve incohérente")
	}
	return nil
}
func optionsSuppression(uid string) string {
	b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{"uid": uid}})
	return string(b)
}
func (r *Rapport) remplacer(s Signal) error {
	ref := r.Lab.Ref
	journal, e := appel(ns, "", "logs", ref.Nom, "-c", "service", "--tail=30")
	if e != nil || !strings.Contains("\n"+journal+"\n", "\nService E3 pret\n") {
		return fmt.Errorf("journal de service indisponible")
	}
	incident := filepath.Join(r.Dossier, "incident.json")
	if e = ecrireJSON(incident, Preuve{utc(), ref, s, "Service E3 pret"}); e != nil {
		return e
	}
	b, e := os.ReadFile(incident)
	if e != nil {
		return e
	}
	r.Empreinte = somme(b)
	preuveSHA := filepath.Join(r.Dossier, "incident.sha256")
	if e = os.WriteFile(preuveSHA, []byte(r.Empreinte+"  incident.json\n"), 0600); e != nil {
		return e
	}
	if _, _, e = courant(&ref); e != nil {
		return e
	}
	b, e = os.ReadFile(incident)
	if e != nil {
		return e
	}
	if e = verifierPreuve(b, r.Empreinte, ref, s); e != nil {
		return e
	}
	if e = r.verdict("Preuve avant suppression", "SHA-256 OK", "SHA-256 OK"); e != nil {
		return e
	}
	if _, e = appel(ns, optionsSuppression(ref.UID), "delete", "--raw=/api/v1/namespaces/"+ns+"/pods/"+ref.Nom, "-f", "-"); e != nil {
		return e
	}
	if e = r.verdict("Suppression conditionnee a UID", "acceptee", "acceptee"); e != nil {
		return e
	}
	fin := time.Now().Add(80 * time.Second)
	for time.Now().Before(fin) {
		_, nv, err := courant(nil)
		if err == nil && nv.UID != ref.UID && nv.Conteneur != ref.Conteneur && nv.Image == ref.Image {
			r.Nouvelle = &nv
			fmt.Println("Ancien UID :", ref.UID)
			fmt.Println("Nouvel UID :", nv.UID)
			if e = r.verdict("Pod pret, meme image", "UID renouvele", "UID renouvele"); e != nil {
				return e
			}
			if r.Essai {
				return r.testerReseau("Service retabli", nv, accessible)
			}
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("remplacement non confirmé, ne pas relancer automatiquement")
}
