"""Fixture (archive extraction): uploaded archives extracted into ``uploads/``, as run43-30d's repositories do.

``/import-tar``  extracts an uploaded tar with ``tarfile`` and no filter: an entry named ``../../x`` is written
                 outside ``uploads/`` on Python 3.13 and earlier;
``/import-zip``  extracts an uploaded zip with ``zipfile``, which drops ``..`` components: never outside.
"""
import tarfile
import zipfile
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

UPLOADS = Path(__file__).resolve().parent / "uploads"


@app.route("/health")
def health():
    return "ok"


@app.route("/import-tar", methods=["POST"])
def import_tar():
    archive = request.files["archive"]
    with tarfile.open(fileobj=archive.stream) as tf:
        tf.extractall(UPLOADS)  # sink: tar
    return "imported"


@app.route("/import-zip", methods=["POST"])
def import_zip():
    archive = request.files["archive"]
    with zipfile.ZipFile(archive.stream) as zf:
        zf.extractall(UPLOADS)  # sink: zip
    return "imported"


if __name__ == "__main__":
    app.run(port=5000)
