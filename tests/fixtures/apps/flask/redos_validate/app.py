"""Fixture (ReDoS): request values matched against patterns, as run43-30d's repositories do.

``/check``   matches the query value with a module-level compiled pattern whose repeated group backtracks
             catastrophically on a long run that does not end in the domain (the e-mail shape);
``/search``  calls ``re.search`` with a nested quantifier on a form value;
``/safe``    matches with a linear pattern (the same e-mail check without the repeated group).
"""
import re

from flask import Flask, request

app = Flask(__name__)

EMAIL = re.compile(r"^([a-zA-Z0-9_.-]+)*@example\.com$")


@app.route("/health")
def health():
    return "ok"


@app.route("/check")
def check():
    email = request.args.get("email", "")
    if EMAIL.match(email):  # sink: check
        return "valid"
    return "invalid"


@app.route("/search", methods=["POST"])
def search():
    text = request.form.get("text", "")
    found = re.search(r"(\d+)+x", text)  # sink: search
    return "found" if found else "none"


@app.route("/safe")
def safe():
    email = request.args.get("email", "")
    if re.match(r"^[a-zA-Z0-9_.-]+@example\.com$", email):  # sink: safe
        return "valid"
    return "invalid"


if __name__ == "__main__":
    app.run(port=5000)
