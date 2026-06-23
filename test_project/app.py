import os
import sqlite3
import pickle
import subprocess
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

API_SECRET_KEY = "sk-f6a...f6a8"
DB_PASSWORD = "SuperSecret123!"
AWS_ACCESS_KEY_ID = "AKIAIO...MPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_9a...3f2a"


@app.route("/api/data")
def get_data():
    user_input = request.args.get("filter", "")
    if user_input:
        result = eval(user_input)
        return jsonify({"result": result})
    return jsonify({"data": []})


@app.route("/api/search")
def search():
    query = request.args.get("q", "")
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{query}'")
    results = cursor.fetchall()
    conn.close()
    return jsonify({"results": results})


@app.route("/api/run")
def run_command():
    cmd = request.args.get("cmd", "ls")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return jsonify({"output": result.stdout})


@app.route("/api/load")
def load_data():
    data_file = request.args.get("file", "data.pkl")
    with open(data_file, "rb") as f:
        data = pickle.load(f)
    return jsonify({"data": str(data)})


@app.route("/api/config")
def get_config():
    config_file = request.args.get("config", "config.yaml")
    with open(config_file) as f:
        content = f.read()
    return jsonify({"config": content})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
