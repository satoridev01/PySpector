"""Fixture (cross-origin access): a JSON API that grants the request's Origin with credentials.

The ``after_request`` hook writes the request's ``Origin`` into ``Access-Control-Allow-Origin`` beside
``Access-Control-Allow-Credentials: true`` for every response: a page on any site reads ``/api/me`` with the user's
cookies.  ``/api/items`` echoes the origin itself but grants no credentials, which a browser never combines with the
user's cookies: it must not verify.
"""
from flask import Flask, jsonify, request, session

app = Flask(__name__)
app.secret_key = "fixture-only"


@app.route("/api/me")
def me():
    return jsonify(user=session.get("user", "guest"))


@app.after_request
def allow_frontend(response):
    origin = request.headers.get("Origin")
    if origin and request.path != "/api/items":
        response.headers["Access-Control-Allow-Origin"] = origin  # sink: hook
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"
    return response


@app.route("/api/items")
def items():
    origin = request.headers.get("Origin", "")
    response = jsonify(items=["a", "b"])
    response.headers["Access-Control-Allow-Origin"] = origin  # sink: public
    return response


if __name__ == "__main__":
    app.run(port=5000)
