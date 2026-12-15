"""Fixture (vulnerable, fixable): mass assignment - a new account is built from the whole JSON body, so the client also
sets the role the model gives every new account by itself.  The route names the one field it expects (``username``)."""
from flask import Flask, jsonify, request

from models import Account, db

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
db.init_app(app)
with app.app_context():
    db.create_all()


@app.route("/health")
def health():
    return "ok"


@app.route("/accounts", methods=["POST"])
def create_account():
    data = request.get_json(silent=True) or {}
    if not data.get("username"):
        return jsonify(error="username is required"), 400
    account = Account(**data)  # sink
    db.session.add(account)
    db.session.commit()
    return jsonify(id=account.id), 201


@app.route("/accounts")
def list_accounts():
    return jsonify([{"id": a.id, "username": a.username, "role": a.role} for a in Account.query.all()])
