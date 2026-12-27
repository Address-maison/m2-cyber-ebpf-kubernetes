// Commande de test sans shell, montée dans les deux pods jetables.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const config = "/tmp/e3-s6.lab/application.conf"
const lecture = "/tmp/e3-blocage.txt"

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func ecrire(path, value string) {
	check(os.MkdirAll("/tmp/e3-s6.lab", 0700))
	check(os.WriteFile(path, []byte(value), 0600))
}
func lire(path string) []byte { b, err := os.ReadFile(path); check(err); return b }
func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serveur":
		fmt.Println("Service E3 pret")
		s := &http.Server{Addr: ":8080", ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "ok")
		})}
		check(s.ListenAndServe())
	case "http":
		ip := net.ParseIP(os.Args[2])
		if ip == nil {
			os.Exit(2)
		}
		client := http.Client{Timeout: 1200 * time.Millisecond}
		rep, err := client.Get("http://" + net.JoinHostPort(ip.String(), "8080") + "/")
		if err != nil {
			if os.IsTimeout(err) {
				fmt.Println("expiration")
				return
			}
			check(err)
		}
		defer rep.Body.Close()
		b, err := io.ReadAll(io.LimitReader(rep.Body, 32))
		check(err)
		if rep.StatusCode != 200 || string(b) != "ok" {
			os.Exit(1)
		}
		fmt.Println("200")
	case "signal":
		ecrire(config, "couleur=bleu\n")
		fmt.Println(len(lire(config)))
	case "lecture":
		// L'enfant ne reçoit aucun chemin arbitraire.
		p := map[string]string{"normal": "/tmp/normal.txt", "protege": lecture, "option": "/tmp/e3-override.txt"}[os.Args[2]]
		if p == "" {
			os.Exit(2)
		}
		b, err := os.ReadFile(p)
		if os.IsPermission(err) {
			os.Exit(13)
		}
		check(err)
		if string(b) != "test" {
			os.Exit(1)
		}
	case "blocage":
		ecrire(lecture, "test")
		ecrire("/tmp/normal.txt", "test")
		ecrire("/tmp/e3-override.txt", "test")
		for _, nom := range []string{"normal", "protege", "option"} {
			err := exec.Command("/lecteur", "lecture", nom).Run()
			result := 0
			if err != nil {
				e, ok := err.(*exec.ExitError)
				if !ok {
					panic(err)
				}
				status := e.Sys().(syscall.WaitStatus)
				if status.Signaled() {
					result = -int(status.Signal())
				} else {
					result = status.ExitStatus()
				}
			}
			fmt.Println(result)
		}
	case "r6":
		for tour := 1; tour <= 5; tour++ {
			for _, op := range []string{"initialisation", "lecture", "modification", "voisin", "restauration"} {
				time.Sleep(320 * time.Millisecond)
				debut := time.Now().UTC()
				switch op {
				case "initialisation", "restauration":
					ecrire(config, "couleur=bleu\n")
				case "modification":
					ecrire(config, "couleur=vert\n")
				case "voisin":
					ecrire("/tmp/e3-s6.lab/journal.txt", "test\n")
				}
				hash := fmt.Sprintf("%x", sha256.Sum256(lire(config)))
				check(json.NewEncoder(os.Stdout).Encode(map[string]any{"Tour": tour, "Operation": op, "Debut": debut, "Fin": time.Now().UTC(), "SHA256": hash}))
			}
		}
	default:
		os.Exit(2)
	}
}
