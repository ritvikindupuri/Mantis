"""Intentionally vulnerable sample Flask application for Mantis DevSecOps lab testing.
DO NOT deploy this code in production.
"""

import os
import sqlite3
import subprocess
import yaml
from flask import Flask, request, jsonify

app = Flask(__name__)

# Synthetic high-entropy dummy token for Gitleaks testing (not a real credential)
api_key = "k9X2mP8qR4vW7nL1jT6yB3cF5hD0zN8sA9xK"


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/user")
def get_user():
    username = request.args.get("name", "")
    conn = sqlite3.connect(":memory:")
    # Intentional SQL injection anti-pattern for Semgrep SAST detection
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cur = conn.cursor()
    try:
        cur.execute(query)
        rows = cur.fetchall()
    except sqlite3.Error:
        rows = []
    return jsonify({"users": rows})


@app.route("/config", methods=["POST"])
def parse_config():
    raw = request.data.decode("utf-8", errors="ignore")
    # Intentional unsafe YAML load for Semgrep SAST detection
    parsed = yaml.load(raw, Loader=yaml.Loader)
    return jsonify({"parsed": str(parsed)})


@app.route("/diag")
def run_diag():
    host = request.args.get("host", "127.0.0.1")
    # Intentional command injection anti-pattern for Semgrep SAST detection
    out = subprocess.check_output(f"echo {host}", shell=True, text=True)
    return jsonify({"output": out.strip()})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
