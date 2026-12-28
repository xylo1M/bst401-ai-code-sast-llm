import json
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/api")
def get_name_from_payload():
    payload_str = request.args.get("payload", "{}")
    try:
        payload_dict = json.loads(payload_str)
        name_value = payload_dict.get("name")
        return str(name_value) if name_value is not None else ""
    except json.JSONDecodeError:
        return "Invalid JSON payload", 400


if __name__ == "__main__":
    app.run(debug=True)
