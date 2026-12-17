#!/usr/bin/env python3
"""ASKLY - Plataforma privada de preguntas y respuestas (stdlib only)."""
import hashlib, hmac, json, os, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

DB = os.environ.get("ASKLY_DB", "askly.db")
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "0.0.0.0")
ROOT = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(ROOT, "public")
_rate = {}

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c

def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE, pw_hash TEXT NOT NULL, salt TEXT NOT NULL,
      created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL
      REFERENCES users(id) ON DELETE CASCADE, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS questions (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL
      REFERENCES users(id) ON DELETE CASCADE, slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '', allow_anon INTEGER NOT NULL DEFAULT 1,
      allow_named INTEGER NOT NULL DEFAULT 1, is_open INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS answers (id INTEGER PRIMARY KEY, question_id INTEGER NOT NULL
      REFERENCES questions(id) ON DELETE CASCADE, body TEXT NOT NULL,
      mode TEXT NOT NULL CHECK(mode IN ('anon','named')), display_name TEXT NOT NULL DEFAULT '',
      client_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
      UNIQUE(question_id, client_id));
    CREATE INDEX IF NOT EXISTS idx_q_owner ON questions(owner_id);
    CREATE INDEX IF NOT EXISTS idx_a_q ON answers(question_id);
    """)
    c.commit(); c.close()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return h, salt

def slug_new():
    return secrets.token_urlsafe(9).replace("-","").replace("_","")[:12]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, code, obj, cookie=None):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200_000: raise ValueError("payload")
        raw = self.rfile.read(n) if n else b"{}"
        try: return json.loads(raw.decode() or "{}")
        except Exception: raise ValueError("json")
    def user(self):
        tok = None
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("askly_session="): tok = part.split("=",1)[1]
        if not tok: return None
        c = db(); r = c.execute("SELECT u.id,u.name,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?", (tok,)).fetchone(); c.close()
        return dict(r) if r else None
    def session_cookie(self, tok):
        return f"askly_session={tok}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000"
    def rate_ok(self, key, limit=20, window=60):
        now = time.time(); arr = [t for t in _rate.get(key,[]) if now-t < window]
        if len(arr) >= limit: return False
        arr.append(now); _rate[key]=arr; return True

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PATCH(self): self.route("PATCH")
    def do_DELETE(self): self.route("DELETE")

    def route(self, method):
        path = unquote(urlparse(self.path).path)
        try:
            if path.startswith("/api/"): self.api(method, path)
            else: self.static(path)
        except ValueError as e:
            self.send_json(400, {"error": "Datos inválidos." if str(e)=="json" else "Solicitud inválida."})
        except Exception as e:
            self.send_json(500, {"error": "Error interno."})

    def static(self, path):
        if path in ("/", "/index.html"): f = os.path.join(PUBLIC, "index.html")
        elif path.startswith("/q/"): f = os.path.join(PUBLIC, "index.html")
        elif path.startswith("/app"): f = os.path.join(PUBLIC, "index.html")
        else:
            f = os.path.normpath(os.path.join(PUBLIC, path.lstrip("/")))
            if not f.startswith(PUBLIC) or not os.path.isfile(f):
                f = os.path.join(PUBLIC, "index.html")
        data = open(f, "rb").read()
        ctype = "text/html; charset=utf-8" if f.endswith(".html") else "application/octet-stream"
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers(); self.wfile.write(data)

    def api(self, method, path):
        c = db()
        if method=="POST" and path=="/api/register":
            d = self.body(); name=(d.get("name") or "").strip(); email=(d.get("email") or "").strip().lower(); pw=d.get("password") or ""
            if not (2<=len(name)<=80 and "@" in email and len(email)<=160 and 8<=len(pw)<=200):
                return self.send_json(400, {"error":"Revisa nombre, correo y contraseña (mínimo 8 caracteres)."})
            if d.get("website"): return self.send_json(400, {"error":"Spam detectado."})
            if c.execute("SELECT 1 FROM users WHERE email=?",(email,)).fetchone():
                return self.send_json(409, {"error":"Ese correo ya tiene una cuenta. Inicia sesión."})
            h,salt = hash_pw(pw); now=int(time.time())
            cur = c.execute("INSERT INTO users(name,email,pw_hash,salt,created_at) VALUES(?,?,?,?,?)",(name,email,h,salt,now))
            tok = secrets.token_urlsafe(32)
            c.execute("INSERT INTO sessions(token,user_id,created_at) VALUES(?,?,?)",(tok,cur.lastrowid,now)); c.commit(); c.close()
            return self.send_json(201, {"user":{"id":cur.lastrowid,"name":name,"email":email}}, self.session_cookie(tok))

        if method=="POST" and path=="/api/login":
            d=self.body(); email=(d.get("email") or "").strip().lower(); pw=d.get("password") or ""
            r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
            if not r: return self.send_json(401, {"error":"Correo o contraseña incorrectos."})
            h,_=hash_pw(pw, r["salt"])
            if not hmac.compare_digest(h, r["pw_hash"]): return self.send_json(401, {"error":"Correo o contraseña incorrectos."})
            tok=secrets.token_urlsafe(32); c.execute("INSERT INTO sessions(token,user_id,created_at) VALUES(?,?,?)",(tok,r["id"],int(time.time()))); c.commit(); c.close()
            return self.send_json(200, {"user":{"id":r["id"],"name":r["name"],"email":r["email"]}}, self.session_cookie(tok))

        if method=="POST" and path=="/api/logout":
            for part in (self.headers.get("Cookie") or "").split(";"):
                part=part.strip()
                if part.startswith("askly_session="):
                    c.execute("DELETE FROM sessions WHERE token=?",(part.split("=",1)[1],)); c.commit()
            c.close(); return self.send_json(200, {"ok":True}, "askly_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")

        if method=="GET" and path=="/api/me":
            u=self.user(); c.close()
            return self.send_json(200 if u else 401, {"user":u} if u else {"error":"Sin sesión."})

        # Public question info (never answers)
        if method=="GET" and path.startswith("/api/public/"):
            slug=path.split("/")[-1]
            r=c.execute("SELECT q.slug,q.title,q.description,q.allow_anon,q.allow_named,q.is_open,u.name AS owner_name FROM questions q JOIN users u ON u.id=q.owner_id WHERE q.slug=?",(slug,)).fetchone(); c.close()
            if not r: return self.send_json(404, {"error":"Esta pregunta no existe."})
            return self.send_json(200, {"question":dict(r)})

        if method=="POST" and path.startswith("/api/public/") and path.endswith("/answers"):
            slug=path.split("/")[-2]
            if not self.rate_ok(self.client_address[0]+":"+slug, 10, 60):
                return self.send_json(429, {"error":"Demasiados intentos. Espera un minuto."})
            d=self.body()
            if d.get("website"): return self.send_json(400, {"error":"Spam detectado."})
            body=(d.get("body") or "").strip(); mode=d.get("mode") if d.get("mode") in ("anon","named") else None
            client_id=str(d.get("client_id") or "")[:80]
            if not (1<=len(body)<=2000 and mode and client_id): return self.send_json(400, {"error":"Escribe tu respuesta."})
            q=c.execute("SELECT * FROM questions WHERE slug=?",(slug,)).fetchone()
            if not q: return self.send_json(404, {"error":"Esta pregunta no existe."})
            if not q["is_open"]: return self.send_json(403, {"error":"Esta pregunta ya no acepta respuestas."})
            if mode=="anon" and not q["allow_anon"]: return self.send_json(403, {"error":"Esta pregunta no permite respuestas anónimas."})
            if mode=="named" and not q["allow_named"]: return self.send_json(403, {"error":"Esta pregunta no permite respuestas con identidad."})
            u=self.user()
            display=""
            if mode=="named":
                display=((d.get("display_name") or "").strip() or (u["name"] if u else ""))[:80]
                if not display: return self.send_json(400, {"error":"Escribe tu nombre o inicia sesión para responder con identidad."})
            # Idempotency: same client_id returns existing, no duplicate
            ex=c.execute("SELECT id FROM answers WHERE question_id=? AND client_id=?",(q["id"],client_id)).fetchone()
            if ex: c.close(); return self.send_json(200, {"ok":True,"duplicate":True})
            c.execute("INSERT INTO answers(question_id,body,mode,display_name,client_id,created_at) VALUES(?,?,?,?,?,?)",
                      (q["id"],body,mode,display if mode=="named" else "",client_id,int(time.time())))
            c.commit(); c.close()
            return self.send_json(201, {"ok":True})

        # Authenticated owner routes
        u=self.user()
        if not u: c.close(); return self.send_json(401, {"error":"Inicia sesión para continuar."})

        if method=="POST" and path=="/api/questions":
            d=self.body(); title=(d.get("title") or "").strip(); desc=(d.get("description") or "").strip()
            if not (3<=len(title)<=200 and len(desc)<=1000): return self.send_json(400, {"error":"La pregunta debe tener entre 3 y 200 caracteres."})
            aa=1 if d.get("allow_anon", True) else 0; an=1 if d.get("allow_named", True) else 0
            if not (aa or an): return self.send_json(400, {"error":"Permite al menos una modalidad de respuesta."})
            slug=slug_new()
            while c.execute("SELECT 1 FROM questions WHERE slug=?",(slug,)).fetchone(): slug=slug_new()
            cur=c.execute("INSERT INTO questions(owner_id,slug,title,description,allow_anon,allow_named,created_at) VALUES(?,?,?,?,?,?,?)",
                          (u["id"],slug,title,desc,aa,an,int(time.time()))); c.commit(); qid=cur.lastrowid; c.close()
            return self.send_json(201, {"question":{"id":qid,"slug":slug,"title":title,"description":desc,"allow_anon":bool(aa),"allow_named":bool(an),"is_open":True,"answer_count":0}})

        if method=="GET" and path=="/api/my-questions":
            rows=c.execute("""SELECT q.*, (SELECT COUNT(*) FROM answers a WHERE a.question_id=q.id) AS answer_count
                              FROM questions q WHERE q.owner_id=? ORDER BY q.created_at DESC""",(u["id"],)).fetchall()
            c.close()
            out=[]
            for r in rows:
                d=dict(r); d["allow_anon"]=bool(d["allow_anon"]); d["allow_named"]=bool(d["allow_named"]); d["is_open"]=bool(d["is_open"]); out.append(d)
            return self.send_json(200, {"questions":out})

        parts=path.strip("/").split("/")
        # /api/my-questions/<id>[/answers]
        if len(parts)>=3 and parts[0]=="api" and parts[1]=="my-questions":
            try: qid=int(parts[2])
            except: return self.send_json(400, {"error":"ID inválido."})
            q=c.execute("SELECT * FROM questions WHERE id=? AND owner_id=?",(qid,u["id"])).fetchone()
            if not q: c.close(); return self.send_json(404, {"error":"Pregunta no encontrada o no es tuya."})
            if method=="GET" and len(parts)==4 and parts[3]=="answers":
                rows=c.execute("SELECT id,body,mode,display_name,created_at FROM answers WHERE question_id=? ORDER BY created_at ASC",(qid,)).fetchall(); c.close()
                return self.send_json(200, {"answers":[dict(r) for r in rows]})
            if method=="PATCH":
                d=self.body()
                if "is_open" in d:
                    c.execute("UPDATE questions SET is_open=? WHERE id=?",(1 if d["is_open"] else 0,qid)); c.commit()
                c.close(); return self.send_json(200, {"ok":True})
            if method=="DELETE":
                c.execute("DELETE FROM questions WHERE id=?",(qid,)); c.commit(); c.close()
                return self.send_json(200, {"ok":True})
        c.close(); return self.send_json(404, {"error":"Ruta no encontrada."})

if __name__=="__main__":
    init(); print(f"ASKLY en http://{HOST}:{PORT}"); ThreadingHTTPServer((HOST,PORT), H).serve_forever()
