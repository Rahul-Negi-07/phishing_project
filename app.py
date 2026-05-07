from flask import Flask, render_template, request, redirect, session
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "secret123"

def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

def create_tables():
    db = get_db()
    db.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, url TEXT, result TEXT, date TEXT)")
    db.commit()
    db.close()

create_tables()

def check_url(url):
    url = url.lower()
    if not url.startswith("http"):
        return "⚠️ Suspicious (Missing http/https)"
    if url.startswith("http://"):
        return "⚠️ Not Secure (HTTP)"
    if any(x in url for x in ["login","bank","verify","secure"]):
        return "🚫 Phishing Detected"
    return "✅ Safe Website"

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/signup", methods=["GET","POST"])
def signup():
    if request.method=="POST":
        u = request.form["username"]
        p = generate_password_hash(request.form["password"])
        db = get_db()
        try:
            db.execute("INSERT INTO users(username,password) VALUES(?,?)",(u,p))
            db.commit()
        except:
            return "User exists"
        db.close()
        return redirect("/login")
    return render_template("signup.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        u = request.form["username"]
        p = request.form["password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?",(u,)).fetchone()
        db.close()
        if user and check_password_hash(user["password"], p):
            session["user"] = u
            return redirect("/dashboard")
        return "Invalid login"
    return render_template("login.html")

@app.route("/dashboard", methods=["GET","POST"])
def dashboard():
    if "user" not in session:
        return redirect("/login")

    db = get_db()
    result=None

    if request.method=="POST":
        url = request.form["url"]
        result = check_url(url)
        db.execute("INSERT INTO scans(url,result,date) VALUES(?,?,?)",
                   (url,result,datetime.now()))
        db.commit()

    scans = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()

    safe = db.execute("SELECT COUNT(*) FROM scans WHERE result LIKE '%Safe%'").fetchone()[0]
    suspicious = db.execute("SELECT COUNT(*) FROM scans WHERE result LIKE '%Suspicious%'").fetchone()[0]
    phishing = db.execute("SELECT COUNT(*) FROM scans WHERE result LIKE '%Phishing%'").fetchone()[0]

    db.close()

    return render_template("dashboard.html",
        result=result, scans=scans,
        safe=safe, suspicious=suspicious, phishing=phishing)

@app.route("/history")
def history():
    if "user" not in session:
        return redirect("/login")
    db = get_db()
    scans = db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    db.close()
    return render_template("history.html", scans=scans)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

if __name__ == "__main__":
    app.run(debug=True)