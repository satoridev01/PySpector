"""Fixture (NoSQL injection): a login that queries MongoDB with values from a JSON body, as run43-30d's
repositories do.

``/login``       puts the body's values into the filter as they are: ``{"username": {"$ne": null}, ...}`` turns
                 the equality into an operator and matches any user;
``/login-safe``  converts them to strings first, so an operator object becomes a plain string that matches nothing.
"""
import os

from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)

client = MongoClient(os.environ.get("MONGODB_URI", "mongodb://localhost:27017/app"), serverSelectionTimeoutMS=3000)
users = client.get_default_database("app")["users"]


@app.route("/health")
def health():
    return "ok"


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    user = users.find_one({"username": data.get("username"), "password": data.get("password")})  # sink: login
    return ("welcome", 200) if user else ("denied", 401)


@app.route("/login-safe", methods=["POST"])
def login_safe():
    data = request.get_json(force=True)
    user = users.find_one({"username": str(data.get("username")), "password": str(data.get("password"))})  # sink: safe
    return ("welcome", 200) if user else ("denied", 401)


if __name__ == "__main__":
    app.run(port=5000)
