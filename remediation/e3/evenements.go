package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"time"
)

// Le flux est filtré par namespace puis par identité, chemin, action et fraîcheur.
type Brut struct {
	Time time.Time
	K    struct {
		Policy   string `json:"policy_name"`
		Action   string
		Function string `json:"function_name"`
		Process  struct {
			Binary string
			Pod    struct {
				Namespace, Name, UID string
				Container            struct{ ID string }
			}
		}
		Args []struct {
			File struct{ Path string } `json:"file_arg"`
			Path string                `json:"string_arg"`
		}
		Return struct {
			Octets string `json:"long_arg"`
		}
	} `json:"process_kprobe"`
}
type Signal struct {
	Heure                                                          time.Time
	Politique, Action, Fonction, Programme, Chemin, UID, Conteneur string
	Octets                                                         int
}

func filtrer(b Brut, ref Cible, debut, maintenant time.Time) (Signal, bool) {
	k := b.K
	p := k.Process.Pod
	var vide Signal
	if b.Time.Before(debut) || b.Time.After(maintenant.Add(time.Second)) || maintenant.Sub(b.Time) > 20*time.Second ||
		p.Namespace != ns || p.Name != ref.Nom || p.UID != ref.UID || p.Container.ID != ref.Conteneur || len(k.Args) == 0 {
		return vide, false
	}
	s := Signal{Heure: b.Time, Politique: k.Policy, Action: k.Action, Fonction: k.Function, Programme: k.Process.Binary, UID: p.UID, Conteneur: p.Container.ID}
	switch k.Policy {
	case "e3-ecriture":
		s.Chemin = k.Args[0].File.Path
		nombre, err := strconv.Atoi(k.Return.Octets)
		s.Octets = nombre
		if err != nil || nombre <= 0 || s.Chemin != fichier || k.Action != "KPROBE_ACTION_POST" || k.Function != "vfs_write" {
			return vide, false
		}
	case "e3-blocage":
		s.Chemin = k.Args[0].Path
		if k.Action != "KPROBE_ACTION_SIGKILL" || s.Chemin != "/tmp/e3-blocage.txt" || s.Programme != "/lecteur" {
			return vide, false
		}
	default:
		return vide, false
	}
	return s, true
}

type Flux struct {
	entree chan Signal
	cmd    *exec.Cmd
	cancel context.CancelFunc
	fin    chan error
}

func ouvrir(lab Cluster) (*Flux, error) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := commande(ctx, "kube-system", "exec", lab.Agent, "-c", "tetragon", "--", "tetra", "getevents", "-o", "json", "--namespace", ns, "--event-types", "PROCESS_KPROBE")
	r, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	f := &Flux{make(chan Signal, 128), cmd, cancel, make(chan error, 1)}
	debut := time.Now()
	if err = cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 8192), 1024*1024)
		var cause error
		for sc.Scan() {
			var b Brut
			if json.Unmarshal(sc.Bytes(), &b) != nil {
				cause = fmt.Errorf("événement JSON illisible")
				cancel()
				break
			}
			if s, ok := filtrer(b, lab.Ref, debut, time.Now()); ok {
				select {
				case f.entree <- s:
				case <-ctx.Done():
				}
			}
		}
		if sc.Err() != nil {
			cause = sc.Err()
		}
		if e := cmd.Wait(); cause == nil {
			cause = e
		}
		if cause == nil {
			cause = fmt.Errorf("flux terminé")
		}
		f.fin <- cause
		close(f.fin)
	}()
	select {
	case e := <-f.fin:
		cancel()
		return nil, e
	case <-time.After(2 * time.Second):
		return f, nil
	}
}
func (f *Flux) fermer() { f.cancel(); <-f.fin }
func (f *Flux) suivant(delai time.Duration) (Signal, error) {
	select {
	case s := <-f.entree:
		return s, nil
	case e := <-f.fin:
		return Signal{}, fmt.Errorf("collecte interrompue : %w", e)
	case <-time.After(delai):
		return Signal{}, fmt.Errorf("aucun événement éligible dans le délai")
	}
}
func (f *Flux) collecter(d time.Duration) ([]Signal, error) {
	var signaux []Signal
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case s := <-f.entree:
			signaux = append(signaux, s)
		case e := <-f.fin:
			return nil, fmt.Errorf("flux interrompu : %w", e)
		case <-timer.C:
			return signaux, nil
		}
	}
}
