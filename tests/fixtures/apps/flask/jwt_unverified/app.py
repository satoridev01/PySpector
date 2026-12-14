"""Fixture (JWT): bearer tokens decoded as run43-30d's repositories do.

``/me``           decodes the bearer token with ``options={"verify_signature": False}`` and answers with the
                  claims it read: any token, signed with any key, is accepted;
``/me-verified``  decodes it with the app's key and ``algorithms=["HS256"]``: a token signed with another key is
                  refused.
"""
import os

import jwt
from flask import Flask, abort, jsonify, request

app = Flask(__name__)

KEY = os.environ.get("JWT_KEY") or os.urandom(32).hex()


def bearer():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        abort(401)
    return header[len("Bearer "):]


@app.route("/health")
def health():
    return "ok"


@app.route("/me")
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        abort(401)
    payload = jwt.decode(token, options={"verify_signature": False})  # sink: me
    return jsonify(user=payload["sub"], role=payload.get("role", "user"))


@app.route("/me-verified")
def me_verified():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        abort(401)
    try:
        payload = jwt.decode(token, KEY, algorithms=["HS256"])  # sink: verified
    except jwt.InvalidTokenError:
        abort(401)
    return jsonify(user=payload["sub"], role=payload.get("role", "user"))


if __name__ == "__main__":
    app.run(port=5000)
