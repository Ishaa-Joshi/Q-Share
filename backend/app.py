import sqlite3, secrets, json, base64, time
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB upload limit
DB = "qshare.db"


# ---------- database helpers ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE,
        password_hash TEXT, public_key TEXT);
    CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY, user_id INTEGER);
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY, sender_id INTEGER, recipient_id INTEGER,
        filename TEXT, size INTEGER, created REAL, package TEXT);
    """)
    con.commit()
    con.close()

def current_user():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    return db().execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,)).fetchone()


# ---------- accounts ----------
@app.post("/register")
def register():
    d = request.get_json()
    if not d or not all(k in d for k in ("username", "password", "publicKey")):
        return jsonify(error="username, password and publicKey required"), 400
    try:
        db().execute(
            "INSERT INTO users(username, password_hash, public_key) VALUES(?,?,?)",
            (d["username"], generate_password_hash(d["password"]), d["publicKey"]))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="username already taken"), 409
    return jsonify(ok=True), 201

@app.post("/login")
def login():
    d = request.get_json()
    u = db().execute("SELECT * FROM users WHERE username = ?", (d.get("username"),)).fetchone()
    if not u or not check_password_hash(u["password_hash"], d.get("password", "")):
        return jsonify(error="wrong username or password"), 401
    token = secrets.token_hex(32)
    db().execute("INSERT INTO sessions(token, user_id) VALUES(?,?)", (token, u["id"]))
    db().commit()
    return jsonify(token=token, username=u["username"])

@app.get("/users")
def list_users():
    me = current_user()
    if not me:
        return jsonify(error="not logged in"), 401
    rows = db().execute("SELECT username FROM users WHERE id != ?", (me["id"],)).fetchall()
    return jsonify(users=[r["username"] for r in rows])

@app.get("/users/<name>/publickey")
def get_public_key(name):
    if not current_user():
        return jsonify(error="not logged in"), 401
    u = db().execute("SELECT public_key FROM users WHERE username = ?", (name,)).fetchone()
    if not u:
        return jsonify(error="no such user"), 404
    return jsonify(username=name, publicKey=u["public_key"])


# ---------- files ----------
@app.post("/files")
def upload():
    me = current_user()
    if not me:
        return jsonify(error="not logged in"), 401
    d = request.get_json()
    rec = db().execute("SELECT id FROM users WHERE username = ?", (d.get("recipient"),)).fetchone()
    if not rec:
        return jsonify(error="recipient not found"), 404
    package = json.dumps(d["package"])  # encrypted file, wrapped key, KEM ciphertext, nonces...
    db().execute(
        "INSERT INTO files(sender_id, recipient_id, filename, size, created, package) VALUES(?,?,?,?,?,?)",
        (me["id"], rec["id"], d.get("filename", "file"), len(package), time.time(), package))
    db().commit()
    return jsonify(ok=True), 201

@app.get("/files")
def inbox():
    me = current_user()
    if not me:
        return jsonify(error="not logged in"), 401
    rows = db().execute(
        "SELECT f.id, f.filename, f.size, f.created, u.username AS sender "
        "FROM files f JOIN users u ON u.id = f.sender_id WHERE f.recipient_id = ? "
        "ORDER BY f.created DESC", (me["id"],)).fetchall()
    return jsonify(files=[dict(r) for r in rows])

@app.get("/files/<int:fid>")
def download(fid):
    me = current_user()
    if not me:
        return jsonify(error="not logged in"), 401
    f = db().execute("SELECT * FROM files WHERE id = ?", (fid,)).fetchone()
    if not f or f["recipient_id"] != me["id"]:   # access control: recipient only
        return jsonify(error="not allowed"), 403
    return jsonify(filename=f["filename"], package=json.loads(f["package"]))


# ---------- DEMO ONLY: used by the test page to simulate an attacker ----------
@app.post("/debug/tamper/<int:fid>")
def tamper(fid):
    if not current_user():
        return jsonify(error="not logged in"), 401
    f = db().execute("SELECT package FROM files WHERE id = ?", (fid,)).fetchone()
    if not f:
        return jsonify(error="not found"), 404
    p = json.loads(f["package"])
    raw = bytearray(base64.b64decode(p["encryptedFile"]))
    raw[0] ^= 1                                   # flip one bit
    p["encryptedFile"] = base64.b64encode(bytes(raw)).decode()
    db().execute("UPDATE files SET package = ? WHERE id = ?", (json.dumps(p), fid))
    db().commit()
    return jsonify(ok=True, note="one bit of the stored ciphertext was flipped")


if __name__ == "__main__":
    init_db()
    app.run(port=5000, debug=True)