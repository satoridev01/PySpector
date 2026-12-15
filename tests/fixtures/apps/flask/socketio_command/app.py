"""Fixture (vulnerable): command injection over a Socket.IO event - the host a client sends with a ``ping`` event
reaches a shell command.  Flask-SocketIO serves the event through the Flask application it wraps."""
import os

from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app)


@app.route("/health")
def health():
    return "ok"


@socketio.on("ping")
def ping(data):
    os.system("echo " + data["host"])  # sink
    return "sent"
