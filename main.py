#!/usr/bin/env python3
"""
Convo Console Pro
Password-protected, color-coded live console viewer with user/IP tracking.
Requires: pip install flask flask-socketio eventlet werkzeug
"""

import os, time, threading
from datetime import timedelta
from functools import wraps
from queue import Queue, Empty
from flask import Flask, render_template_string, request, redirect, url_for, session, abort, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from flask_socketio import SocketIO, emit, disconnect

# ---------------- CONFIG ----------------
USERNAME = os.environ.get("CONVO_USER", "admin")
_env_pass = os.environ.get("CONVO_PASS", "password")
PASSWORD_HASH = generate_password_hash(_env_pass)
LOG_FILE = os.environ.get("CONVO_LOG_FILE", "convo_server.log")
SECRET_KEY = os.environ.get("CONVO_SECRET_KEY", os.urandom(24).hex())

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=3)
socketio = SocketIO(app, cors_allowed_origins="*")

# ---------------- SECURITY ----------------
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def client_ip():
    if "X-Forwarded-For" in request.headers:
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr or "Unknown"

LOGIN_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Login | Convo Console</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font-family:sans-serif;background:#0f172a;color:#eee;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#1e293b;padding:25px;border-radius:12px;width:340px;box-shadow:0 0 20px #0006}
input{width:100%;padding:10px;margin:8px 0;border:none;border-radius:8px;background:#334155;color:#fff}
button{width:100%;padding:10px;background:#0ea5a5;border:none;border-radius:8px;font-weight:bold;color:#012}
</style>
</head>
<body>
<div class="card">
<h2>🔐 Convo Server</h2>
<form method="post">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button type="submit">Login</button>
</form>
</div>
</body>
</html>
"""

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form["username"] == USERNAME and check_password_hash(PASSWORD_HASH, request.form["password"]):
            session["logged_in"] = True
            session["username"] = USERNAME
            session["ip"] = client_ip()
            return redirect("/")
        return render_template_string(LOGIN_HTML) + "<p style='color:red;text-align:center'>Invalid credentials</p>"
    return render_template_string(LOGIN_HTML)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ---------------- MAIN PAGE ----------------
INDEX_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Convo Live Console</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{background:#0b1220;color:#e6eef8;font-family:monospace;margin:0;display:flex;flex-direction:column;height:100vh}
header{background:#061026;padding:10px 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap}
header .info{font-size:14px;color:#93c5fd}
header .legend span{margin-right:8px}
#console{flex:1;overflow:auto;padding:10px;background:#050c1a}
.line{white-space:pre-wrap;margin-bottom:2px;}
.info{color:#10b981}
.warn{color:#facc15}
.error{color:#ef4444}
.debug{color:#3b82f6}
.other{color:#e5e7eb}
button{background:#0ea5a5;border:none;padding:6px 10px;border-radius:6px;color:#011;font-weight:bold;margin-left:8px}
</style>
</head>
<body>
<header>
  <div>
    🖥️ <b>Convo Live Console</b><br>
    <span class="info">👤 {{ user }}</span> | 
    <span class="info">🌐 {{ ip }}</span>
  </div>
  <div class="legend">
    <span style="color:#10b981">● INFO</span>
    <span style="color:#facc15">● WARN</span>
    <span style="color:#ef4444">● ERROR</span>
    <span style="color:#3b82f6">● DEBUG</span>
    <button id="clearBtn">Clear</button>
    <a href="/logout"><button>Logout</button></a>
  </div>
</header>
<div id="console"></div>

<script src="https://cdn.socket.io/4.7.2/socket.io.min.js"></script>
<script>
const socket = io();
const consoleEl = document.getElementById('console');
document.getElementById('clearBtn').onclick = ()=> consoleEl.innerHTML='';

function classify(line){
  const L=line.toUpperCase();
  if(L.includes('ERROR')||L.includes('FAIL')||L.includes('CRIT')) return 'error';
  if(L.includes('WARN')) return 'warn';
  if(L.includes('INFO')) return 'info';
  if(L.includes('DEBUG')) return 'debug';
  return 'other';
}
function addLine(line){
  const div=document.createElement('div');
  div.className='line '+classify(line);
  div.textContent=line;
  consoleEl.appendChild(div);
  consoleEl.scrollTop=consoleEl.scrollHeight;
}
socket.on('initial_lines', lines=>{ lines.forEach(addLine); });
socket.on('console_line', addLine);
socket.on('unauthorized', ()=>{ alert('Unauthorized'); window.location='/login'; });
</script>
</body>
</html>
"""

@app.route("/")
@login_required
def index():
    return render_template_string(INDEX_HTML, user=session.get("username"), ip=session.get("ip"))

# ---------------- LOG TAIL THREAD ----------------
q = Queue()
stop_flag = threading.Event()

def tail_file(path, q, stop_flag):
    if not os.path.exists(path):
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [INFO] Log file created.\n")
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while not stop_flag.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            q.put(line.rstrip())

def sample_logs(path, stop_flag):
    i=1
    while not stop_flag.is_set():
        with open(path,"a",encoding="utf-8") as f:
            if i%5==0:
                f.write(f"{time.strftime('%H:%M:%S')} [ERROR] Failed connection #{i}\n")
            elif i%3==0:
                f.write(f"{time.strftime('%H:%M:%S')} [WARN] Slow response #{i}\n")
            elif i%7==0:
                f.write(f"{time.strftime('%H:%M:%S')} [DEBUG] Debug info #{i}\n")
            else:
                f.write(f"{time.strftime('%H:%M:%S')} [INFO] Normal activity #{i}\n")
        i+=1
        time.sleep(2)

threading.Thread(target=tail_file, args=(LOG_FILE,q,stop_flag), daemon=True).start()
threading.Thread(target=sample_logs, args=(LOG_FILE,stop_flag), daemon=True).start()

def broadcaster():
    while True:
        try:
            line=q.get(timeout=1)
            socketio.emit("console_line", line)
        except Empty:
            continue
threading.Thread(target=broadcaster, daemon=True).start()

@socketio.on("connect")
def connect():
    if not session.get("logged_in"):
        emit("unauthorized","login required");disconnect();return
    lines=[]
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE,"r",encoding="utf-8",errors="ignore") as f:
            lines=f.read().splitlines()[-200:]
    emit("initial_lines", lines)

if __name__=="__main__":
    print("🚀 Convo Console Pro Running → http://127.0.0.1:5000")
    print("Username:", USERNAME)
    print("Password:", _env_pass)
    socketio.run(app, host="0.0.0.0", port=5000)
