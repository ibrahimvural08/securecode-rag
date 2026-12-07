# Webhook URL önizleme servisi
import urllib.request
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/preview", methods=["POST"])
def preview():
    url = request.json.get("url", "")
    if not url.startswith("http"):
        return jsonify(error="only http(s) urls"), 400
    with urllib.request.urlopen(url, timeout=5) as resp:
        body = resp.read(2048).decode("utf-8", "replace")
    return jsonify(status=resp.status, snippet=body)
