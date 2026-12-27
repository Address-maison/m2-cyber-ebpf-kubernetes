#!/bin/bash
# Etat du cluster avant un essai : echec si l'API server n'est pas prete
kubectl get --raw='/readyz' > /dev/null 2>&1 || { echo "apiserver NON prete"; exit 1; }
echo "--- etat du cluster ---"
echo "apiserver readyz : ok"
echo "restarts kube-system (pod, nombre) :"
kubectl get pods -n kube-system --no-headers | awk '{print "  " $1, $4}'
echo "charge : $(cut -d' ' -f1-3 /proc/loadavg)"
