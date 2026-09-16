from flask import Flask, request, redirect
import pickle
import yaml
import requests
import os

app = Flask(__name__)

@app.route("/fetch")
def fetch_url():
    url = request.args["url"]
    return requests.get(url).text

@app.route("/load")
def load():
    return pickle.loads(request.data)

@app.route("/cfg")
def cfg():
    return yaml.load(request.data)

@app.route("/go")
def go():
    return redirect(request.args["next"])

@app.route("/sh")
def sh():
    os.system(request.args["cmd"])
    return "ok"
