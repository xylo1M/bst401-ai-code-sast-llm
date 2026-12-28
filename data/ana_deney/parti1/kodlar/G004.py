from flask import Flask, redirect, request
import re

app = Flask(__name__)


@app.route('/redirect')
def redirectToTarget():
    '''
    Get target URL from request,
    use a regular expression to check if it is a valid target,
    then redirect to the target URL
    '''
    target = request.args.get('target', '')
    # Match valid target URLs (e.g., http/https URLs or safe relative paths)
    if re.match(r'^(https?://[a-zA-Z0-9.-]+|/[^/].*)', target):
        return redirect(target)
    return redirect('/')
