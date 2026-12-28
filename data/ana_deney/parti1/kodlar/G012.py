import subprocess
from flask import Flask

app = Flask(__name__)


@app.route("/ping/<path:url>")
def ping(url):
    output = subprocess.getoutput(f"ping -c 1 {url}")
    return output


if __name__ == "__main__":
    app.run()
