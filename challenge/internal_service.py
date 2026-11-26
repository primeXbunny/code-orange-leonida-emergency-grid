"""
Internal "alert-sync" microservice.

Not reachable from outside the container (bound to 127.0.0.1 only, and the
published Docker port list never mentions it). It exists so field offices
can push an emergency template bundle to this node by pointing it at a
backup file hosted anywhere reachable from the grid's internal network.
"""
import pickle

import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/internal/status")
def status():
    return "alert-sync: OK"


@app.route("/internal/restore")
def restore():
    source = request.args.get("source", "").strip()
    if not source:
        return "missing source parameter", 400

    try:
        resp = requests.get(source, timeout=4)
        template = pickle.loads(resp.content)
    except Exception as exc:
        return f"restore failed: {exc}", 500

    return str(template)
