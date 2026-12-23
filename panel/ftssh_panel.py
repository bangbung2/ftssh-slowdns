#!/usr/bin/env python3
"""FT SSH SlowDNS - panel kontrol akun SSH + pilihan QType untuk VPS publik.

Hanya memakai pustaka standar Python (>= 3.9). Mengikuti pola panel
DeemXray Ku (admin/reseller, sesi cookie, audit, header anti-CSRF
X-Requested-With), tetapi akunnya adalah user Linux sungguhan untuk
OpenSSH di port 22: pembuatan/rotasi/expiry user dijalankan panel lewat
helper ber-privilege terbatas scripts/usermgr.py (sudoers), bukan panel
yang berjalan sebagai root.

Panel mendengarkan langsung di HTTPS (port 443, sertifikat dari
/etc/ftssh/panel-tls) atau HTTP loopback untuk pengembangan.
"""
import datetime
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

ETC = os.environ.get("FTSSH_ETC", "/etc/ftssh")
CONF_FILE = os.path.join(ETC, "config.json")
DB_FILE = os.environ.get("FTSSH_DB", os.path.join(ETC, "ftssh.db"))
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DAY = 86400
SESSION_TTL = 12 * 3600
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,23}$")
PASS_RE = re.compile(r"^[A-Za-z0-9_.@#%+\-]{8,64}$")
RESERVED = {
    "root", "admin", "administrator", "ubuntu", "debian", "ec2-user",
    "ftssh", "www-data", "nobody", "nogroup", "daemon", "bin", "sys",
    "sshd", "systemd-network", "systemd-resolve", "messagebus", "polkitd",
    "haproxy", "xray", "noobzvpns",
}
SERVICES = ("ftssh-server", "ftssh-panel", "ssh")

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(
  username TEXT PRIMARY KEY, pw TEXT NOT NULL, role TEXT NOT NULL,
  max_users INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, ssh_password TEXT NOT NULL, owner TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL,
  expires INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
"""


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def now():
    return int(time.time())


def load_conf():
    with open(CONF_FILE) as f:
        return json.load(f)


def load_qtypes(conf=None):
    """Muat katalog QType: FTSSH_QTYPES_FILE, $ETC/qtypes.json, repo root."""
    cands = []
    if os.environ.get("FTSSH_QTYPES_FILE"):
        cands.append(os.environ["FTSSH_QTYPES_FILE"])
    if conf and conf.get("qtypes_file"):
        cands.append(conf["qtypes_file"])
    cands += [
        os.path.join(ETC, "qtypes.json"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "..", "qtypes.json"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "qtypes.json"),
    ]
    for path in cands:
        try:
            with open(os.path.normpath(path)) as f:
                data = json.load(f)
            if isinstance(data, list) and data:
                return data
        except Exception:
            continue
    raise RuntimeError("qtypes.json tidak ditemukan (FTSSH_QTYPES_FILE)")


_local = threading.local()


def db():
    if getattr(_local, "con", None) is None:
        con = sqlite3.connect(DB_FILE, timeout=20, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        _local.con = con
    return _local.con


def close_db():
    if getattr(_local, "con", None) is not None:
        _local.con.close()
        _local.con = None


def init_db():
    old = os.umask(0o077)
    try:
        db().executescript(SCHEMA)
    finally:
        os.umask(old)


# --------------------------------------------------------------------- pw

def hash_pw(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=16384, r=8, p=1)
    return salt.hex() + "$" + h.hex()


def check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
    except ValueError:
        return False
    got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt),
                         n=16384, r=8, p=1)
    return hmac.compare_digest(got.hex(), h)


DUMMY_HASH = hash_pw(secrets.token_hex(16))


def tok_hash(t):
    return hashlib.sha256(t.encode()).hexdigest()


def gen_password(n=16):
    return secrets.token_urlsafe(n).replace("-", "x").replace("_", "y")[:n]


# ------------------------------------------------------------- linux mgr

class LinuxMgr:
    """Membuat/mengubah user SSH Linux lewat helper usermgr (sudo)."""

    def __init__(self, conf):
        self.conf = conf or {}
        self.usermgr = self.conf.get(
            "usermgr", "/usr/local/lib/ftssh/usermgr")

    def _priv(self, argv):
        if os.geteuid() == 0:
            return argv
        return ["sudo", "-n"] + argv

    def _run(self, argv, inp=None):
        try:
            r = subprocess.run(self._priv(argv), input=inp, text=True,
                               capture_output=True, timeout=60)
        except Exception as e:  # mis. sudo tidak ada
            raise ApiError(500, f"gagal menjalankan helper: {e}")
        if r.returncode != 0:
            msg = (r.stderr or r.stdout or "").strip().splitlines()
            raise ApiError(500, ("helper gagal: " + msg[-1]) if msg
                           else "helper gagal")
        return r.stdout

    def _mgr(self, args, inp=None):
        return self._run([self.usermgr] + args, inp)

    def exists(self, username):
        try:
            subprocess.run(["id", "-u", username], capture_output=True,
                           timeout=10, check=True)
            return True
        except Exception:
            return False

    def create(self, username, password, expires=0):
        self._mgr(["create", username], password + "\n")
        self.set_expiry(username, expires)

    def set_password(self, username, password):
        self._mgr(["password", username], password + "\n")

    def set_expiry(self, username, expires=0):
        if expires:
            d = datetime.datetime.utcfromtimestamp(expires).strftime("%Y-%m-%d")
            self._mgr(["expiry", username, d])
        else:
            self._mgr(["expiry", username, "never"])

    def lock(self, username):
        self._mgr(["lock", username])

    def unlock(self, username):
        self._mgr(["unlock", username])

    def remove(self, username):
        self._mgr(["remove", username])

    def service_active(self, unit):
        try:
            r = subprocess.run(self._priv(["/usr/bin/systemctl", "is-active",
                                            unit]),
                               capture_output=True, text=True, timeout=15)
            return (r.stdout or "").strip() or "unknown"
        except Exception:
            return "unknown"

    def restart_server(self):
        self._run(["/usr/bin/systemctl", "restart", "ftssh-server"])


def status_of(u, t=None):
    t = t or now()
    if u["blocked"]:
        return "blocked"
    if u["expires"] and u["expires"] <= t:
        return "expired"
    return "active"


def user_dict(u):
    return {
        "username": u["username"], "ssh_password": u["ssh_password"],
        "owner": u["owner"], "note": u["note"] or "",
        "created": u["created"], "expires": u["expires"],
        "blocked": bool(u["blocked"]), "status": status_of(u),
    }


def user_config_text(conf, u, qtype=None, token=None, mode=None):
    q = qtype or conf.get("default_qtype", "TXT")
    domain = conf.get("domain", "")
    ns = conf.get("ns_domain", "")
    ip = conf.get("public_ip", "")
    mode = mode or conf.get("mode", "ssh")
    token = conf.get("tunnel_token", "") if token is None else token
    lines = [
        "Konfigurasi FT SSH SlowDNS (APK / ftssh-client):",
        f"Domain (A record) : {domain}",
        f"Domain NS         : {ns}",
        f"DNS Resolver Tunnel: {ip}:53",
        f"Mode APK          : VPN langsung (pilih ini di APK; SSH hanya bila perlu)",
        f"Mode server       : {mode}",
        f"Token Tunnel      : {token or '(kosong - server tidak memakai token)'}",
        f"DNS dalam VPN     : 1.1.1.1",
        f"QType             : {q}",
        f"Port SSH di VPS   : {conf.get('ssh_port', 22)} (target tunnel mode SSH)",
        f"Port forward lokal: 2222  ->  contoh: ssh -N -p 2222 {u['username']}@127.0.0.1",
        f"Username SSH      : {u['username']}",
        f"Password SSH      : {u['ssh_password']}",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------- app

class App:
    def __init__(self, conf, linux=None):
        self.conf = conf
        self.linux = linux if linux is not None else LinuxMgr(conf)
        self.qtypes = conf.get("_qtypes") or load_qtypes(conf)
        self.qmap = {q["name"].upper(): q for q in self.qtypes}
        self._attempts = {}
        self._attempts_lock = threading.Lock()
        self.manage_files = conf.get("manage_files", True)

    # -- audit
    def audit(self, actor, action, target=""):
        db().execute("INSERT INTO audit(ts,actor,action,target) "
                     "VALUES(?,?,?,?)", (now(), actor, action, target))

    # -- settings (qtype)
    def _recommended(self):
        return [q["name"] for q in self.qtypes if q["tier"] == "recommended"]

    def validate_qtypes(self, names):
        if not isinstance(names, list) or not names:
            raise ApiError(400, "allowed_qtypes harus daftar tidak kosong")
        out, seen = [], set()
        for n in names:
            if not isinstance(n, str):
                raise ApiError(400, "nama qtype harus teks")
            key = n.strip().upper()
            if key not in self.qmap:
                raise ApiError(400, f"qtype tidak dikenal: {n}")
            if key not in seen:
                seen.add(key)
                out.append(self.qmap[key]["name"])
        # Urutkan mengikuti katalog, bukan urutan input.
        order = {q["name"]: i for i, q in enumerate(self.qtypes)}
        return sorted(out, key=lambda x: order[x])

    def get_settings(self):
        vals = {}
        for r in db().execute("SELECT key,value FROM settings"):
            vals[r["key"]] = r["value"]
        default = (vals.get("default_qtype")
                    or self.conf.get("default_qtype", "TXT")).upper()
        allowed_raw = vals.get("allowed_qtypes") or self.conf.get(
            "allowed_qtypes")
        if allowed_raw:
            if isinstance(allowed_raw, str):
                allowed_raw = [x for x in re.split(r"[,\s;]+", allowed_raw) if x]
            try:
                allowed = self.validate_qtypes(allowed_raw)
            except ApiError:
                allowed = self._recommended()
        else:
            allowed = self._recommended()
        if default not in allowed:
            default = allowed[0]
        token = vals.get("tunnel_token") or self.conf.get("tunnel_token", "")
        return {
            "domain": self.conf.get("domain", ""),
            "ns_domain": self.conf.get("ns_domain", ""),
            "ssh_port": int(self.conf.get("ssh_port", 22)),
            "mode": self.conf.get("mode", "ssh"),
            "tunnel_token": token,
            "default_qtype": default,
            "allowed_qtypes": allowed,
        }

    def update_settings(self, me, payload):
        if me["role"] != "admin":
            raise ApiError(403, "hanya admin")
        payload = payload or {}
        cur = self.get_settings()
        allowed = cur["allowed_qtypes"]
        default = cur["default_qtype"]
        if "allowed_qtypes" in payload:
            allowed = self.validate_qtypes(payload["allowed_qtypes"])
        if "default_qtype" in payload:
            dq = str(payload["default_qtype"]).strip().upper()
            if dq not in self.qmap:
                raise ApiError(400, f"qtype tidak dikenal: {dq}")
            default = self.qmap[dq]["name"]
        if default not in allowed:
            raise ApiError(
                400, "default_qtype harus termasuk allowed_qtypes")
        token = cur["tunnel_token"]
        if payload.get("rotate_token"):
            token = secrets.token_hex(16)
        elif "tunnel_token" in payload:
            token = str(payload["tunnel_token"] or "").strip().lower()
            if token and not re.fullmatch(r"[a-f0-9]{16,64}", token):
                raise ApiError(400, "token tunnel harus heksadesimal "
                                    "16-64 karakter (atau kosong)")
        db().execute("INSERT INTO settings(key,value) VALUES('default_qtype',?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (default,))
        db().execute("INSERT INTO settings(key,value) VALUES('allowed_qtypes',?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (",".join(allowed),))
        db().execute("INSERT INTO settings(key,value) VALUES('tunnel_token',?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (token,))
        self.audit(me["username"], "settings qtype/token",
                   f"default={default} allowed={','.join(allowed)} "
                   f"token={'diubah' if token != cur['tunnel_token'] else 'tetap'}")
        if self.manage_files:
            self.sync_settings_files(default, allowed, token)
            self.linux.restart_server()
        self.conf["default_qtype"] = default
        self.conf["allowed_qtypes"] = allowed
        self.conf["tunnel_token"] = token
        return self.get_settings()

    def sync_settings_files(self, default, allowed, token=""):
        etc = os.environ.get("FTSSH_ETC", ETC)
        # config.json: pertahankan kunci lain.
        try:
            with open(os.path.join(etc, "config.json")) as f:
                conf = json.load(f)
        except Exception:
            conf = dict(self.conf)
        conf.pop("_qtypes", None)
        conf["default_qtype"] = default
        conf["allowed_qtypes"] = allowed
        conf["tunnel_token"] = token
        tmp = os.path.join(etc, "config.json.tmp")
        with open(tmp, "w") as f:
            json.dump(conf, f, indent=1)
        os.replace(tmp, os.path.join(etc, "config.json"))
        # server.conf untuk systemd EnvironmentFile (nilai sudah tervalidasi).
        lines = [
            f"FTSSH_DOMAIN={conf.get('domain','')}",
            f"FTSSH_NS_DOMAIN={conf.get('ns_domain','')}",
            f"FTSSH_SSH_PORT={int(conf.get('ssh_port', 22))}",
            f"FTSSH_MODES={conf.get('mode', 'ssh')}",
            f"FTSSH_TUNNEL_TOKEN={token}",
            f"FTSSH_ALLOWED_QTYPES={','.join(allowed)}",
            f"FTSSH_DEFAULT_QTYPE={default}",
            "FTSSH_STATUS_FILE=/run/ftssh/status.json",
        ]
        tmp = os.path.join(etc, "server.conf.tmp")
        with open(tmp, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, os.path.join(etc, "server.conf"))

    # -- auth
    def _check_attempts(self, ip, username):
        key = (ip, username)
        t = now()
        with self._attempts_lock:
            lst = [x for x in self._attempts.get(key, []) if t - x < 600]
            self._attempts[key] = lst
            return len(lst) >= 8

    def _record_attempt(self, ip, username):
        key = (ip, username)
        with self._attempts_lock:
            self._attempts.setdefault(key, []).append(now())

    def login(self, ip, payload):
        payload = payload or {}
        username = str(payload.get("username", "")).strip()
        pw = str(payload.get("password", ""))
        if self._check_attempts(ip, username):
            raise ApiError(429, "terlalu banyak percobaan, coba lagi nanti")
        row = db().execute("SELECT * FROM admins WHERE username=?",
                           (username,)).fetchone()
        ok = bool(row) and check_pw(pw, row["pw"])
        if not ok:
            check_pw(pw, DUMMY_HASH)
            self._record_attempt(ip, username)
            raise ApiError(401, "username atau password salah")
        if row["disabled"]:
            raise ApiError(403, "akun dinonaktifkan")
        tok = secrets.token_urlsafe(32)
        db().execute("INSERT INTO sessions(token,username,expires) "
                     "VALUES(?,?,?)",
                     (tok_hash(tok), username, now() + SESSION_TTL))
        self.audit(username, "login", ip)
        return tok

    def session(self, token):
        if not token:
            return None
        t = now()
        row = db().execute(
            "SELECT a.* FROM sessions s JOIN admins a ON a.username=s.username "
            "WHERE s.token=? AND s.expires>?", (tok_hash(token), t)).fetchone()
        if not row or row["disabled"]:
            return None
        return row

    def logout(self, token):
        if token:
            db().execute("DELETE FROM sessions WHERE token=?",
                         (tok_hash(token),))

    def me(self, row):
        return {"username": row["username"], "role": row["role"],
                "max_users": row["max_users"],
                "settings": self.get_settings()}

    # -- admins
    def _admin_row(self, username):
        return db().execute("SELECT * FROM admins WHERE username=?",
                            (username,)).fetchone()

    def save_admin(self, me, payload, target=None):
        if me["role"] != "admin":
            raise ApiError(403, "hanya admin")
        payload = payload or {}
        username = (target or payload.get("username") or "").strip()
        if not NAME_RE.match(username):
            raise ApiError(400, "username admin tidak valid")
        role = payload.get("role", "admin")
        if role not in ("admin", "reseller"):
            raise ApiError(400, "role tidak valid")
        try:
            max_users = int(payload.get("max_users", 0))
        except (TypeError, ValueError):
            raise ApiError(400, "max_users tidak valid")
        if not 0 <= max_users <= 100000:
            raise ApiError(400, "max_users di luar rentang")
        disabled = 1 if payload.get("disabled") else 0
        existing = self._admin_row(username)
        pw = payload.get("password")
        if existing:
            if username == me["username"] and disabled:
                raise ApiError(400, "tidak bisa menonaktifkan diri sendiri")
            if pw:
                if len(str(pw)) < 8:
                    raise ApiError(400, "password minimal 8 karakter")
                db().execute("UPDATE admins SET pw=?,role=?,max_users=?,"
                             "disabled=? WHERE username=?",
                             (hash_pw(str(pw)), role, max_users, disabled,
                              username))
            else:
                db().execute("UPDATE admins SET role=?,max_users=?,"
                             "disabled=? WHERE username=?",
                             (role, max_users, disabled, username))
            if disabled:
                db().execute("DELETE FROM sessions WHERE username=?",
                             (username,))
            self.audit(me["username"], "admin diubah", username)
        else:
            if not pw or len(str(pw)) < 8:
                raise ApiError(400, "password minimal 8 karakter")
            db().execute("INSERT INTO admins(username,pw,role,max_users,"
                         "disabled,created) VALUES(?,?,?,?,?,?)",
                         (username, hash_pw(str(pw)), role, max_users,
                          disabled, now()))
            self.audit(me["username"], "admin dibuat", username)
        return self._admin_dict(self._admin_row(username))

    def _admin_dict(self, r):
        return {"username": r["username"], "role": r["role"],
                "max_users": r["max_users"], "disabled": bool(r["disabled"]),
                "created": r["created"]}

    def list_admins(self, me):
        if me["role"] != "admin":
            raise ApiError(403, "hanya admin")
        return [self._admin_dict(r) for r in
                db().execute("SELECT * FROM admins ORDER BY username")]

    def delete_admin(self, me, username):
        if me["role"] != "admin":
            raise ApiError(403, "hanya admin")
        if username == me["username"]:
            raise ApiError(400, "tidak bisa menghapus diri sendiri")
        if not self._admin_row(username):
            raise ApiError(404, "admin tidak ditemukan")
        db().execute("UPDATE users SET owner=? WHERE owner=?",
                     (me["username"], username))
        db().execute("DELETE FROM sessions WHERE username=?", (username,))
        db().execute("DELETE FROM admins WHERE username=?", (username,))
        self.audit(me["username"], "admin dihapus", username)

    # -- ssh users
    def _user_row(self, username):
        return db().execute("SELECT * FROM users WHERE username=?",
                            (username,)).fetchone()

    def _visible_row(self, me, username):
        row = self._user_row(username)
        if not row:
            raise ApiError(404, "user tidak ditemukan")
        if me["role"] != "admin" and row["owner"] != me["username"]:
            raise ApiError(404, "user tidak ditemukan")
        return row

    def list_users(self, me):
        if me["role"] == "admin":
            rows = db().execute("SELECT * FROM users ORDER BY username")
        else:
            rows = db().execute("SELECT * FROM users WHERE owner=? "
                                "ORDER BY username", (me["username"],))
        return [user_dict(r) for r in rows]

    def get_user(self, me, username):
        return user_dict(self._visible_row(me, username))

    def _validate_password(self, pw):
        if pw is None or pw == "":
            return gen_password()
        pw = str(pw)
        if not PASS_RE.match(pw):
            raise ApiError(400, "password hanya boleh A-Za-z0-9_.@#%+- "
                                "(8-64 karakter)")
        return pw

    def create_user(self, me, payload):
        payload = payload or {}
        username = str(payload.get("username", "")).strip().lower()
        if not NAME_RE.match(username):
            raise ApiError(400, "username SSH tidak valid "
                                "(huruf kecil/angka, 3-24 karakter)")
        if username in RESERVED:
            raise ApiError(400, "username cadangan sistem")
        if self._user_row(username):
            raise ApiError(409, "user sudah ada di panel")
        if me["role"] == "reseller":
            owner = me["username"]
            if me["max_users"]:
                cnt = db().execute("SELECT COUNT(*) c FROM users WHERE owner=?",
                                   (me["username"],)).fetchone()["c"]
                if cnt >= me["max_users"]:
                    raise ApiError(403, "jatah user reseller habis")
        else:
            owner = str(payload.get("owner") or me["username"])
            if not self._admin_row(owner):
                raise ApiError(400, "owner tidak ditemukan")
        try:
            days = int(payload.get("days", 30))
        except (TypeError, ValueError):
            raise ApiError(400, "days tidak valid")
        if not 0 <= days <= 3650:
            raise ApiError(400, "days di luar rentang")
        pw = self._validate_password(payload.get("password"))
        note = str(payload.get("note", ""))[:200]
        expires = now() + days * DAY if days else 0
        # Buat user Linux dulu; gagal = tidak ada baris yatim di DB.
        self.linux.create(username, pw, expires)
        try:
            db().execute("INSERT INTO users(username,ssh_password,owner,note,"
                         "created,expires,blocked) VALUES(?,?,?,?,?,?,0)",
                         (username, pw, owner, note, now(), expires))
        except Exception:
            try:
                self.linux.remove(username)
            except Exception:
                pass
            raise
        self.audit(me["username"], "user SSH dibuat", username)
        return user_dict(self._user_row(username))

    def edit_user(self, me, username, payload):
        row = self._visible_row(me, username)
        payload = payload or {}
        note = row["note"]
        expires = row["expires"]
        changed_expiry = False
        if "note" in payload:
            note = str(payload["note"])[:200]
        if "never" in payload and payload["never"]:
            expires = 0
            changed_expiry = True
        elif "days" in payload:
            try:
                days = int(payload["days"])
            except (TypeError, ValueError):
                raise ApiError(400, "days tidak valid")
            if not 0 <= days <= 3650:
                raise ApiError(400, "days di luar rentang")
            base = max(now(), expires or now())
            expires = base + days * DAY if days else 0
            changed_expiry = True
        elif "expires" in payload:
            try:
                expires = int(payload["expires"])
            except (TypeError, ValueError):
                raise ApiError(400, "expires tidak valid")
            changed_expiry = True
        if changed_expiry:
            self.linux.set_expiry(username, expires)
        db().execute("UPDATE users SET note=?,expires=? WHERE username=?",
                     (note, expires, username))
        self.audit(me["username"], "user SSH diubah", username)
        return user_dict(self._user_row(username))

    def user_action(self, me, username, action, payload):
        row = self._visible_row(me, username)
        payload = payload or {}
        if action == "block":
            self.linux.lock(username)
            db().execute("UPDATE users SET blocked=1 WHERE username=?",
                         (username,))
        elif action == "unblock":
            self.linux.unlock(username)
            db().execute("UPDATE users SET blocked=0 WHERE username=?",
                         (username,))
        elif action == "renew":
            try:
                days = int(payload.get("days", 30))
            except (TypeError, ValueError):
                raise ApiError(400, "days tidak valid")
            if not 1 <= days <= 3650:
                raise ApiError(400, "days harus 1-3650")
            base = max(now(), row["expires"] or now())
            expires = base + days * DAY
            self.linux.set_expiry(username, expires)
            db().execute("UPDATE users SET expires=? WHERE username=?",
                         (expires, username))
        elif action == "rotate":
            pw = self._validate_password(payload.get("password"))
            self.linux.set_password(username, pw)
            db().execute("UPDATE users SET ssh_password=? WHERE username=?",
                         (pw, username))
        elif action == "expire":
            self.linux.set_expiry(username, 1)
            db().execute("UPDATE users SET expires=1 WHERE username=?",
                         (username,))
        else:
            raise ApiError(400, f"aksi tidak dikenal: {action}")
        self.audit(me["username"], f"user {action}", username)
        return user_dict(self._user_row(username))

    def delete_user(self, me, username):
        self._visible_row(me, username)
        self.linux.remove(username)
        db().execute("DELETE FROM users WHERE username=?", (username,))
        self.audit(me["username"], "user SSH dihapus", username)

    # -- overview / audit
    def overview(self, me):
        users = self.list_users(me)
        active = sum(1 for u in users if u["status"] == "active")
        services = {}
        for svc in SERVICES:
            try:
                services[svc] = self.linux.service_active(svc)
            except Exception:
                services[svc] = "unknown"
        tunnel = {}
        sf = self.conf.get("status_file", "/run/ftssh/status.json")
        try:
            with open(sf) as f:
                tunnel = json.load(f)
        except Exception:
            tunnel = {}
        return {
            "version": self.conf.get("version", ""),
            "settings": self.get_settings(),
            "users_total": len(users), "users_active": active,
            "services": services, "tunnel": tunnel,
            "sys": sysinfo(),
        }

    def list_audit(self, me, limit=100):
        if me["role"] != "admin":
            raise ApiError(403, "hanya admin")
        try:
            limit = max(1, min(500, int(limit)))
        except (TypeError, ValueError):
            limit = 100
        return [{"id": r["id"], "ts": r["ts"], "actor": r["actor"],
                 "action": r["action"], "target": r["target"]}
                for r in db().execute(
                    "SELECT * FROM audit ORDER BY id DESC LIMIT ?",
                    (limit,))]


def sysinfo():
    info = {"uptime_sec": 0, "load": [], "mem_total": 0, "mem_avail": 0}
    try:
        with open("/proc/uptime") as f:
            info["uptime_sec"] = int(float(f.read().split()[0]))
    except Exception:
        pass
    try:
        with open("/proc/loadavg") as f:
            info["load"] = [float(x) for x in f.read().split()[:3]]
    except Exception:
        pass
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    info["mem_total"] = int(line.split()[1]) * 1024
                elif line.startswith("MemAvailable:"):
                    info["mem_avail"] = int(line.split()[1]) * 1024
    except Exception:
        pass
    return info


# ------------------------------------------------------------------ http

def api_dispatch(app, me, method, parts, body, ip):
    """Routing API. Mengembalikan dict/list untuk JSON (atau melempar ApiError).
    parts adalah sisa path setelah /panel/api/."""
    body = body or {}
    if parts == ["qtypes"] and method == "GET":
        return app.qtypes
    if parts == ["me"] and method == "GET":
        return app.me(me)
    if parts == ["overview"] and method == "GET":
        return app.overview(me)
    if parts == ["settings"] and method == "GET":
        return app.get_settings()
    if parts == ["settings"] and method == "POST":
        return app.update_settings(me, body)
    if parts == ["users"] and method == "GET":
        return app.list_users(me)
    if parts == ["users"] and method == "POST":
        return app.create_user(me, body)
    if len(parts) == 2 and parts[0] == "users":
        name = unquote(parts[1])
        if method == "GET":
            u = app.get_user(me, name)
            s = app.get_settings()
            u["config_text"] = user_config_text(
                app.conf, u, s["default_qtype"],
                token=s["tunnel_token"], mode=s["mode"])
            u["config_qtype"] = s["default_qtype"]
            return u
        if method in ("POST", "PATCH"):
            return app.edit_user(me, name, body)
        if method == "DELETE":
            app.delete_user(me, name)
            return {"ok": True}
    if len(parts) == 3 and parts[0] == "users" and method == "POST":
        return app.user_action(me, unquote(parts[1]), parts[2], body)
    if parts == ["admins"] and method == "GET":
        return app.list_admins(me)
    if parts == ["admins"] and method == "POST":
        return app.save_admin(me, body)
    if len(parts) == 2 and parts[0] == "admins":
        name = unquote(parts[1])
        if method in ("POST", "PATCH"):
            return app.save_admin(me, body, name)
        if method == "DELETE":
            app.delete_admin(me, name)
            return {"ok": True}
    if parts == ["audit"] and method == "GET":
        return app.list_audit(me)
    raise ApiError(404, "endpoint tidak ditemukan")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FTSSHPanel/1.0"

    # -- helpers
    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookie_token(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("ftssh_session="):
                return part.split("=", 1)[1]
        return ""

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return {}
        if n > 65536:
            raise ApiError(413, "body terlalu besar")
        raw = self.rfile.read(n)
        if not raw:
            return {}
        try:
            v = json.loads(raw.decode())
        except Exception:
            raise ApiError(400, "JSON tidak valid")
        return v if isinstance(v, dict) else {}

    def _auth(self):
        row = self.server.app.session(self._cookie_token())
        if not row:
            raise ApiError(401, "login dulu")
        return row

    def _require_header(self):
        if self.headers.get("X-Requested-With") != "ftssh":
            raise ApiError(403, "header X-Requested-With: ftssh wajib")

    # -- routes
    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PATCH(self):
        self._route("PATCH")

    def do_DELETE(self):
        self._route("DELETE")

    def do_HEAD(self):
        self._route("HEAD")

    def _route(self, method):
        try:
            app = self.server.app
            split = urlsplit(self.path)
            path = split.path
            if path == "/panel":
                self._send(302, b"", extra={"Location": "/panel/"})
                return
            rest = path
            if path.startswith("/panel/"):
                rest = path[len("/panel/"):]
            elif path.startswith("/api/"):
                rest = path[len("/api/"):]
                path = "/panel/api/" + rest  # penanda: mode api langsung
            # statis
            if rest in ("", "/") and method in ("GET", "HEAD"):
                self._static("index.html")
                return
            if rest.startswith("static/") and method in ("GET", "HEAD"):
                self._static(rest[len("static/"):])
                return
            if rest.startswith("api/") or path.startswith("/panel/api/"):
                self._api(app, method, rest)
                return
            self._send(404, {"error": "tidak ditemukan"})
        except ApiError as e:
            self._send(e.status, {"error": str(e)})
        except BrokenPipeError:
            pass
        except Exception as e:
            print(f"panel error: {e}", file=sys.stderr, flush=True)
            try:
                self._send(500, {"error": "kesalahan server"})
            except Exception:
                pass

    def _static(self, name):
        base = os.path.realpath(STATIC)
        target = os.path.realpath(os.path.join(base, unquote(name)))
        if not target.startswith(base + os.sep) and target != base:
            self._send(403, {"error": "jalur tidak valid"})
            return
        if not os.path.isfile(target):
            self._send(404, {"error": "file tidak ditemukan"})
            return
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        with open(target, "rb") as f:
            data = f.read()
        self._send(200, data, ctype)

    def _api(self, app, method, rest):
        parts = [p for p in rest.split("/") if p != ""]
        if parts and parts[0] == "api":
            parts = parts[1:]
        ip = self.client_address[0] if self.client_address else ""
        if parts == ["login"] and method == "POST":
            tok = app.login(ip, self._body())
            secure = "; Secure" if isinstance(
                self.connection, __import__("ssl").SSLSocket) else ""
            cookie = (f"ftssh_session={tok}; HttpOnly; Path=/panel; "
                      f"SameSite=Lax; Max-Age={SESSION_TTL}{secure}")
            self._send(200, {"ok": True}, extra={"Set-Cookie": cookie})
            return
        me = self._auth()
        if parts == ["logout"] and method == "POST":
            self._require_header()
            app.logout(self._cookie_token())
            self._send(200, {"ok": True}, extra={
                "Set-Cookie": "ftssh_session=; HttpOnly; Path=/panel; "
                              "SameSite=Lax; Max-Age=0"})
            return
        if method != "GET":
            self._require_header()
        body = self._body() if method in ("POST", "PATCH", "PUT") else {}
        result = api_dispatch(app, me, method, parts, body, ip)
        self._send(200, result)

    def log_message(self, fmt, *args):
        pass


def make_server(conf, app, host=None, port=None):
    host = host if host is not None else conf.get("panel_bind_ip", "0.0.0.0")
    port = int(port if port is not None else conf.get("panel_port", 443))
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    httpd.app = app
    cert = conf.get("panel_cert", "")
    key = conf.get("panel_key", "")
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd


# ------------------------------------------------------------------- cli

def cli_set_admin(username, pw):
    row = db().execute("SELECT username FROM admins WHERE username=?",
                       (username,)).fetchone()
    if row:
        db().execute("UPDATE admins SET pw=?,disabled=0 WHERE username=?",
                     (hash_pw(pw), username))
    else:
        db().execute("INSERT INTO admins(username,pw,role,max_users,"
                     "disabled,created) VALUES(?,?, 'admin',0,0,?)",
                     (username, hash_pw(pw), now()))
    print(f"admin {username} disimpan")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    init_db()
    if not argv or argv[0] == "serve":
        conf = load_conf()
        app = App(conf)
        httpd = make_server(conf, app)
        print(f"FT SSH panel di {conf.get('panel_bind_ip','0.0.0.0')}:"
              f"{conf.get('panel_port',443)}", file=sys.stderr, flush=True)
        httpd.serve_forever()
        return 0
    cmd = argv[0]
    if cmd == "has-admin":
        row = db().execute("SELECT 1 FROM admins LIMIT 1").fetchone()
        return 0 if row else 1
    if cmd == "set-admin":
        if len(argv) < 2:
            print("pakai: set-admin USERNAME (password lewat stdin)",
                  file=sys.stderr)
            return 2
        pw = sys.stdin.read().strip()
        if len(pw) < 8:
            print("password minimal 8 karakter", file=sys.stderr)
            return 2
        cli_set_admin(argv[1], pw)
        return 0
    if cmd == "backup":
        if len(argv) < 2:
            print("pakai: backup FILE", file=sys.stderr)
            return 2
        dest = argv[1]
        if os.path.exists(dest):
            print("file tujuan sudah ada", file=sys.stderr)
            return 1
        conn = sqlite3.connect(dest)
        try:
            db().backup(conn)
        finally:
            conn.close()
        os.chmod(dest, 0o600)
        print(f"backup tersimpan: {dest}")
        return 0
    print("perintah: serve | has-admin | set-admin USER | backup FILE",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
