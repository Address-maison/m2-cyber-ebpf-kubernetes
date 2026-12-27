package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const ns = "e3-remediation"
const ctxLab = "kind-securite-ebpf"
const fichier = "/tmp/e3-s6.lab/application.conf"
const service = "e3-cible"
const temoin = "e3-temoin"

type Proprietaire struct {
	Kind, Name, UID string
	Controller      bool
}
type Objet struct {
	Metadata struct {
		Name, Namespace, UID, ResourceVersion string
		Labels                                map[string]string
		OwnerReferences                       []Proprietaire
		DeletionTimestamp                     *string
	}
	Spec struct {
		NodeName    string
		Replicas    int
		Containers  []struct{ Name, Image string }
		PodSelector struct {
			MatchLabels      map[string]string
			MatchExpressions []any
		}
		PolicyTypes     []string
		Ingress, Egress []any
	}
	Status struct {
		PodIP             string
		Conditions        []struct{ Type, Status string }
		ContainerStatuses []struct {
			Name, ContainerID, ImageID string
			Ready                      bool
		}
	}
}
type Cible struct{ Nom, UID, Conteneur, Image, Noeud, IP string }
type Cluster struct {
	Agent string
	Ref   Cible
	Modes map[string]string
}

func commande(c context.Context, espace string, args ...string) *exec.Cmd {
	return exec.CommandContext(c, "kubectl", append([]string{"--context", ctxLab, "-n", espace}, args...)...)
}
func appel(espace, entree string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := commande(c, espace, args...)
	if entree != "" {
		cmd.Stdin = strings.NewReader(entree)
	}
	b, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("kubectl %s en échec (%w)", args[0], err)
	}
	return strings.TrimSpace(string(b)), nil
}
func get(espace string, dest any, args ...string) error {
	s, err := appel(espace, "", append(append([]string{"get"}, args...), "-o", "json")...)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(s), dest)
}
func unique(espace, sel string, extra ...string) (Objet, error) {
	var liste struct{ Items []Objet }
	if err := get(espace, &liste, append([]string{"pods", "-l", sel}, extra...)...); err != nil {
		return Objet{}, err
	}
	if len(liste.Items) != 1 {
		return Objet{}, fmt.Errorf("un seul pod attendu pour %s", sel)
	}
	p := liste.Items[0]
	if !pret(p) {
		return Objet{}, fmt.Errorf("pod indisponible : %s", sel)
	}
	return p, nil
}
func pret(p Objet) bool {
	if p.Metadata.DeletionTimestamp != nil {
		return false
	}
	for _, cond := range p.Status.Conditions {
		if cond.Type == "Ready" && cond.Status == "True" {
			return true
		}
	}
	return false
}
func parent(o Objet, genre string) (Objet, error) {
	var res Objet
	for _, r := range o.Metadata.OwnerReferences {
		if r.Controller && r.Kind == genre && r.UID != "" {
			if e := get(ns, &res, strings.ToLower(genre), r.Name); e != nil {
				return res, e
			}
			if r.UID == res.Metadata.UID {
				return res, nil
			}
		}
	}
	return res, fmt.Errorf("propriétaire %s absent ou modifié", genre)
}
func identifier(p Objet) (Cible, error) {
	m := p.Metadata
	if !pret(p) || m.Namespace != ns || !strings.HasPrefix(m.Name, service+"-") || m.UID == "" ||
		m.Labels["app"] != service || m.Labels["intervention"] != "autorisee" ||
		len(p.Spec.Containers) != 1 || p.Spec.Containers[0].Image != "e3-temoin:1" ||
		len(p.Status.ContainerStatuses) != 1 {
		return Cible{}, fmt.Errorf("ressource hors périmètre")
	}
	c := p.Status.ContainerStatuses[0]
	if !c.Ready || c.Name != "service" || c.ContainerID == "" || p.Status.PodIP == "" || c.ImageID == "" {
		return Cible{}, fmt.Errorf("conteneur non conforme")
	}
	return Cible{m.Name, m.UID, c.ContainerID, c.ImageID, p.Spec.NodeName, p.Status.PodIP}, nil
}
func courant(ref *Cible) (Objet, Cible, error) {
	p, e := unique(ns, "app="+service)
	if e != nil {
		return p, Cible{}, e
	}
	r, e := identifier(p)
	if e != nil {
		return p, r, e
	}
	if ref != nil && *ref != r {
		return p, r, fmt.Errorf("identité modifiée depuis la réception")
	}
	rs, e := parent(p, "ReplicaSet")
	if e != nil {
		return p, r, e
	}
	dep, e := parent(rs, "Deployment")
	if e != nil {
		return p, r, e
	}
	if dep.Metadata.Name != service || dep.Spec.Replicas != 1 {
		return p, r, fmt.Errorf("déploiement non conforme")
	}
	return p, r, nil
}

type Politique struct {
	Name, Namespace, Mode, State, Error string
	Enabled                             bool
	Hooks                               []struct{ State string } `json:"hook_statuses"`
}

func politiques(agent string) ([]Politique, error) {
	var res struct{ Policies []Politique }
	s, err := appel("kube-system", "", "exec", agent, "-c", "tetragon", "--", "tetra", "tracingpolicy", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(s), &res); err != nil {
		return nil, err
	}
	var liste []Politique
	for _, p := range res.Policies {
		if p.Namespace == ns {
			liste = append(liste, p)
		}
	}
	return liste, nil
}
func prevol(mode string) (Cluster, error) {
	var lab Cluster
	c, e := exec.Command("kubectl", "config", "current-context").Output()
	if e != nil || strings.TrimSpace(string(c)) != ctxLab {
		return lab, fmt.Errorf("contexte local %s requis", ctxLab)
	}
	var espace Objet
	if e = get(ns, &espace, "namespace", ns); e != nil {
		return lab, e
	}
	if espace.Metadata.Labels["projet"] != ns {
		return lab, fmt.Errorf("namespace non dédié")
	}
	p, r, e := courant(nil)
	if e != nil {
		return lab, e
	}
	if mode != "liberer" && p.Metadata.Labels["quarantaine"] != "" {
		return lab, fmt.Errorf("quarantaine déjà active")
	}
	agent, e := unique("kube-system", "app.kubernetes.io/name=tetragon", "--field-selector", "spec.nodeName="+r.Noeud)
	if e != nil {
		return lab, e
	}
	lab = Cluster{agent.Metadata.Name, r, map[string]string{}}
	if mode == "liberer" {
		return lab, nil
	}
	pols, e := politiques(lab.Agent)
	if e != nil {
		return lab, e
	}
	for _, p := range pols {
		if !p.Enabled || len(p.Hooks) == 0 {
			return lab, fmt.Errorf("politique indisponible %s : %s", p.Name, p.Error)
		}
		for _, h := range p.Hooks {
			if h.State != "STATUS_LOADED" {
				return lab, fmt.Errorf("sonde en cours de chargement")
			}
		}
		lab.Modes[p.Name] = p.Mode
	}
	attendus := 1
	if mode == "n2" {
		attendus = 2
		if lab.Modes["e3-blocage"] != "TP_MODE_ENFORCE" {
			return lab, fmt.Errorf("Sigkill non chargé")
		}
	}
	if len(lab.Modes) != attendus || lab.Modes["e3-ecriture"] != "TP_MODE_MONITOR_ONLY" {
		return lab, fmt.Errorf("politiques inattendues pour %s", mode)
	}
	return lab, nil
}
func execPod(pod string, args ...string) (string, error) {
	return appel(ns, "", append([]string{"exec", pod, "--", "/service"}, args...)...)
}
func netOK(obj Objet) bool {
	labels := obj.Spec.PodSelector.MatchLabels
	types := map[string]bool{}
	for _, v := range obj.Spec.PolicyTypes {
		types[v] = true
	}
	return len(labels) == 2 && labels["app"] == service && labels["quarantaine"] == "active" &&
		len(obj.Spec.PodSelector.MatchExpressions) == 0 && types["Ingress"] && types["Egress"] &&
		len(obj.Spec.Ingress) == 0 && len(obj.Spec.Egress) == 0
}
func changer(ref Cible, actif bool) error {
	p, _, e := courant(&ref)
	if e != nil {
		return e
	}
	op := map[string]string{"op": "remove", "path": "/metadata/labels/quarantaine"}
	marque := p.Metadata.Labels["quarantaine"]
	if actif {
		if marque != "" {
			return fmt.Errorf("label déjà présent")
		}
		var pols struct{ Items []Objet }
		if e = get(ns, &pols, "networkpolicies"); e != nil {
			return e
		}
		if len(pols.Items) != 1 || !netOK(pols.Items[0]) {
			return fmt.Errorf("filtrage ambigu ou incomplet")
		}
		op["op"] = "add"
		op["value"] = "active"
	} else if marque != "active" {
		return fmt.Errorf("aucune quarantaine active")
	}
	patch, _ := json.Marshal([]map[string]string{
		{"op": "test", "path": "/metadata/uid", "value": ref.UID},
		{"op": "test", "path": "/metadata/resourceVersion", "value": p.Metadata.ResourceVersion}, op})
	_, e = appel(ns, "", "patch", "pod", ref.Nom, "--type=json", "-p", string(patch))
	return e
}
func reseau(ref Cible) (string, error) {
	if _, _, e := courant(&ref); e != nil {
		return "", e
	}
	t, e := unique(ns, "app=e3-temoin")
	if e != nil {
		return "", e
	}
	if t.Metadata.Name != temoin {
		return "", fmt.Errorf("témoin incorrect")
	}
	var resultats []string
	for _, p := range [][2]string{{temoin, ref.IP}, {ref.Nom, t.Status.PodIP}, {ref.Nom, "127.0.0.1"}} {
		rep, e := execPod(p[0], "http", p[1])
		if e != nil {
			return "", e
		}
		resultats = append(resultats, rep)
	}
	return strings.Join(resultats, "/"), nil
}
