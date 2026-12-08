"""Flask web dashboard and JSON API."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from . import __version__
from .model import DEFAULT_MODEL_PATH, load_model, predict

MAX_BATCH = 50


def create_app(model_path: str = str(DEFAULT_MODEL_PATH)) -> Flask:
    app = Flask(__name__)
    app.config["MODEL_PATH"] = model_path
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # reject oversized requests

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"
        )
        return resp

    @app.get("/")
    def index():
        metrics = load_model(app.config["MODEL_PATH"]).get("metrics", {})
        return render_template("index.html", metrics=metrics, version=__version__)

    @app.post("/api/check")
    def api_check():
        data = request.get_json(silent=True) or {}
        url = data.get("url", "")
        if not isinstance(url, str):
            return jsonify(error="'url' must be a string"), 400
        try:
            return jsonify(predict(url, app.config["MODEL_PATH"]))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/batch")
    def api_batch():
        data = request.get_json(silent=True) or {}
        urls = data.get("urls", [])
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            return jsonify(error="'urls' must be a list of strings"), 400
        if len(urls) > MAX_BATCH:
            return jsonify(error=f"Maximum {MAX_BATCH} URLs per request"), 400
        try:
            return jsonify(results=[predict(u, app.config["MODEL_PATH"]) for u in urls if u.strip()])
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", version=__version__)

    @app.get("/api/model")
    def model_info():
        metrics = dict(load_model(app.config["MODEL_PATH"]).get("metrics", {}))
        metrics.pop("report", None)
        return jsonify(metrics)

    return app


if __name__ == "__main__":
    create_app().run(debug=True)
