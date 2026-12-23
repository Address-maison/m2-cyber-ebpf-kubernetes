"""Exécuté dans client-e3 via l'entrée standard de kubectl exec."""
import http.client
import json
import math
import sys
import time


def percentile(values, p):
    return values[math.ceil(p * len(values)) - 1]


def run(seconds):
    if not 1 <= seconds <= 120:
        raise ValueError("Durée attendue entre 1 et 120 s")
    elapsed_ms = []
    errors = 0
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        t = time.monotonic()
        connection = http.client.HTTPConnection("e3-http", 5000, timeout=2)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            if response.status != 200 or response.read() != b"OK":
                errors += 1
            else:
                elapsed_ms.append((time.monotonic() - t) * 1000)
        except (OSError, http.client.HTTPException):
            errors += 1
            time.sleep(0.1)
        finally:
            connection.close()
    duration = time.monotonic() - start
    if not elapsed_ms:
        raise RuntimeError(f"Aucune réponse valide ({errors} erreurs)")
    elapsed_ms.sort()
    return dict(seconds=duration, ok=len(elapsed_ms), errors=errors,
                rps=len(elapsed_ms) / duration,
                p50_ms=percentile(elapsed_ms, .50),
                p95_ms=percentile(elapsed_ms, .95),
                p99_ms=percentile(elapsed_ms, .99))


if __name__ == "__main__":
    print(json.dumps(run(int(sys.argv[1]))))
