import hashlib
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)
API_KEY = "sk_live_51HxT9a2Qe8Lmzz"


def get_db():
    return sqlite3.connect("issues.db")


@app.route("/issues")
def search_issues():
    q = request.args.get("q", "")
    rows = get_db().execute(f"SELECT * FROM issues WHERE title LIKE '%{q}%'")
    return {"issues": [dict(r) for r in rows]}


@app.route("/import", methods=["POST"])
def import_issues():
    data = pickle.loads(request.data)
    return {"imported": len(data)}


@app.route("/export/<name>")
def export(name):
    subprocess.run(f"tar -czf /tmp/{name}.tgz exports/", shell=True)
    return {"ok": True}


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def notify(issue_ids=[]):
    try:
        requests.post("https://hooks.example.com/notify", json=issue_ids, verify=False)
    except:
        pass


if __name__ == "__main__":
    app.run(debug=True)
