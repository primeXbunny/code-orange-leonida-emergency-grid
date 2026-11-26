import os
import secrets
import threading

import requests
from flask import Flask, Response, render_template, request, send_from_directory
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)

BULLETINS = [
    {"time": "02:14", "level": "ADVISORY", "text": "Tropical system upgraded to Hurricane Annette."},
    {"time": "04:40", "level": "WATCH", "text": "Hurricane watch issued for Leonida coastal counties."},
    {"time": "07:05", "level": "WARNING", "text": "Mandatory evacuation advised for low-lying districts."},
    {"time": "09:52", "level": "CODE ORANGE", "text": "Landfall window narrowed. Emergency grid on standby."},
]

RADAR_BLOCKLIST = ["127.0.0.1", "localhost", "0.0.0.0", "::1"]


@app.route("/")
def home():
    return render_template("index.html", bulletins=BULLETINS[-2:])


@app.route("/alerts")
def alerts():
    return render_template("alerts.html", bulletins=BULLETINS)


@app.route("/radar", methods=["GET"])
def radar():
    return render_template("radar.html")


@app.route("/radar/fetch")
def radar_fetch():
    """
    Pulls a supplementary radar overlay from an external feed so the map can
    show third-party storm-tracking providers alongside the official feed.
    Internal network addresses are blocked.
    """
    url = request.args.get("url", "").strip()
    if not url:
        return "missing url parameter", 400

    lowered = url.lower()
    if any(bad in lowered for bad in RADAR_BLOCKLIST):
        return "blocked: internal network addresses are not permitted", 403

    try:
        resp = requests.get(url, timeout=4)
    except Exception as exc:
        return f"fetch failed: {exc}", 502

    content_type = resp.headers.get("Content-Type", "application/octet-stream")
    return Response(resp.content, status=resp.status_code, content_type=content_type)


@app.route("/report", methods=["GET", "POST"])
def report():
    uploaded_name = None
    if request.method == "POST":
        photo = request.files.get("photo")
        if photo and photo.filename:
            safe_name = secure_filename(photo.filename) or "report.dat"
            uploaded_name = f"{secrets.token_hex(6)}_{safe_name}"
            photo.save(os.path.join(UPLOAD_DIR, uploaded_name))
    return render_template("report.html", uploaded=uploaded_name)


@app.route("/uploads/<path:filename>")
def uploads(filename):
    return send_from_directory(UPLOAD_DIR, filename)


@app.route("/diagnostics")
def diagnostics():
    return render_template("diagnostics.html")


@app.route("/healthz")
def healthz():
    return {"status": "grid-degraded"}


def run_internal_service():
    # Imported lazily so the vulnerable deserialization path lives in its
    # own module, isolated from the public-facing routes above.
    import internal_service

    # threaded=True matters here: the restore chain is self-referential
    # (this node calls back out to the public node), so a single-threaded
    # dev server would deadlock waiting on its own in-flight request.
    internal_service.app.run(host="127.0.0.1", port=8500, use_reloader=False, threaded=True)


if __name__ == "__main__":
    threading.Thread(target=run_internal_service, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, threaded=True)
