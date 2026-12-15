"""Fixture (served upload): uploads saved under the name their sender chose.

``/upload``  saves the file in ``uploads/`` under its own name and serves that directory back inline: an ``.html``
             upload comes back as a page of the application's origin;
``/attach``  saves it the same way in ``attachments/``, but serves that directory only as downloads
             (``Content-Disposition: attachment``): it must not verify.
"""
import os

from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
UPLOAD_ATTACHMENTS = "attachments"


@app.route("/health")
def health():
    return "ok"


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_FOLDER, f.filename))  # sink: inline
    return jsonify(url="/uploads/" + f.filename)


@app.route("/uploads/<path:name>")
def uploaded(name):
    return send_from_directory(UPLOAD_FOLDER, name)


@app.route("/attach", methods=["POST"])
def attach():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_ATTACHMENTS, f.filename))  # sink: download
    return jsonify(url="/attachments/" + f.filename)


@app.route("/attachments/<path:name>")
def attachment(name):
    return send_from_directory(UPLOAD_ATTACHMENTS, name, as_attachment=True)


if __name__ == "__main__":
    app.run(port=5000)
