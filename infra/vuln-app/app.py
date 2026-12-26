from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.route("/")
def index():
    return "Appli cible du lab (volontairement vulnerable). Usage : /ping?host=127.0.0.1\n"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VOLONTAIREMENT VULNERABLE : injection de commande (lab isole uniquement)
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)
    return "<pre>" + out.stdout + out.stderr + "</pre>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
