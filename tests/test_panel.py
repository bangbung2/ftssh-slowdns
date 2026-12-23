import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["FTSSH_ETC"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(ROOT, "panel"))
import ftssh_panel as p  # noqa: E402


class FakeLinux:
    """Stand-in untuk LinuxMgr: mencatat panggilan, tidak menyentuh sistem."""

    def __init__(self):
        self.calls = []
        self.users = {}

    def create(self, u, pw, expires=0):
        self.calls.append(("create", u))
        self.users[u] = (pw, expires)

    def set_password(self, u, pw):
        self.calls.append(("password", u))
        self.users[u] = (pw, self.users.get(u, ("", 0))[1])

    def set_expiry(self, u, expires=0):
        self.calls.append(("expiry", u, expires))

    def lock(self, u):
        self.calls.append(("lock", u))

    def unlock(self, u):
        self.calls.append(("unlock", u))

    def remove(self, u):
        self.calls.append(("remove", u))
        self.users.pop(u, None)

    def service_active(self, unit):
        return "active"

    def restart_server(self):
        self.calls.append(("restart_server",))


class Base(unittest.TestCase):
    def setUp(self):
        p.init_db()
        for t in ("admins", "users", "sessions", "settings", "audit"):
            p.db().execute("DELETE FROM " + t)
        self.linux = FakeLinux()
        self.conf = {
            "domain": "ft98.example.ccwu.cc",
            "ns_domain": "ns-ft98.example.ccwu.cc",
            "public_ip": "192.0.2.98",
            "ssh_port": 22,
        }
        self.app = p.App(self.conf, linux=self.linux)
        self.app.manage_files = False
        boss = {"username": "boss", "role": "admin"}
        self.app.save_admin(boss, {"username": "boss",
                                   "password": "password1",
                                   "role": "admin"})
        self.app.save_admin(boss, {"username": "toko",
                                   "password": "password2",
                                   "role": "reseller", "max_users": 1})
        self.boss, self.toko = [
            p.db().execute("SELECT * FROM admins WHERE username=?",
                           (n,)).fetchone() for n in ("boss", "toko")]

    def make(self, me=None, **kw):
        b = {"username": "budi", "password": "rahasia123", "days": 30}
        b.update(kw)
        return self.app.create_user(me or self.boss, b)

    def raw(self, name="budi"):
        return p.db().execute("SELECT * FROM users WHERE username=?",
                              (name,)).fetchone()


class Accounts(Base):
    def test_create_and_status(self):
        u = self.make()
        self.assertEqual(u["status"], "active")
        self.assertEqual(u["ssh_password"], "rahasia123")
        self.assertIn(("create", "budi"), self.linux.calls)
        self.assertAlmostEqual(u["expires"], time.time() + 30 * p.DAY, delta=5)
        p.db().execute("UPDATE users SET expires=1")
        self.assertEqual(p.status_of(self.raw()), "expired")

    def test_block_unblock(self):
        self.make()
        self.app.user_action(self.boss, "budi", "block", {})
        self.assertEqual(p.status_of(self.raw()), "blocked")
        self.assertIn(("lock", "budi"), self.linux.calls)
        self.app.user_action(self.boss, "budi", "unblock", {})
        self.assertEqual(p.status_of(self.raw()), "active")

    def test_renew_extends(self):
        self.make(days=10)
        u = self.app.user_action(self.boss, "budi", "renew", {"days": 5})
        self.assertAlmostEqual(u["expires"], time.time() + 15 * p.DAY,
                               delta=5)

    def test_rotate_password(self):
        self.make()
        u = self.app.user_action(self.boss, "budi", "rotate",
                                 {"password": "baruku123"})
        self.assertEqual(u["ssh_password"], "baruku123")
        self.assertEqual(self.linux.users["budi"][0], "baruku123")

    def test_delete_removes_linux_user(self):
        self.make()
        self.app.delete_user(self.boss, "budi")
        self.assertIsNone(self.raw())
        self.assertIn(("remove", "budi"), self.linux.calls)

    def test_bad_input(self):
        for kw in ({"username": "../x"}, {"username": "a b"},
                   {"username": "root"}, {"username": "ab"},
                   {"password": "-p; rm -rf"}, {"days": -1}):
            with self.assertRaises(p.ApiError, msg=str(kw)):
                self.make(**kw)

    def test_duplicate_409(self):
        self.make()
        with self.assertRaises(p.ApiError) as e:
            self.make()
        self.assertEqual(e.exception.status, 409)

    def test_generated_password(self):
        u = self.make(password="")
        self.assertTrue(len(u["ssh_password"]) >= 12)

    def test_config_text_has_port22_and_qtype(self):
        u = self.make()
        txt = p.user_config_text(self.conf, u)
        self.assertIn("ns-ft98.example.ccwu.cc", txt)
        self.assertIn("Port SSH di VPS", txt)
        self.assertIn(": 22", txt)
        self.assertIn("budi", txt)


class Access(Base):
    def test_reseller_isolation_and_limit(self):
        self.make()
        self.assertEqual(self.app.list_users(self.toko), [])
        for f in (lambda: self.app.get_user(self.toko, "budi"),
                  lambda: self.app.delete_user(self.toko, "budi"),
                  lambda: self.app.user_action(self.toko, "budi",
                                               "block", {})):
            with self.assertRaises(p.ApiError) as e:
                f()
            self.assertEqual(e.exception.status, 404)
        self.make(self.toko, username="milikku")
        with self.assertRaises(p.ApiError) as e:
            self.make(self.toko, username="lainnya")
        self.assertEqual(e.exception.status, 403)

    def test_login_lockout(self):
        tok = self.app.login("ip1", {"username": "boss",
                                     "password": "password1"})
        self.assertEqual(self.app.session(tok)["username"], "boss")
        self.assertIsNone(self.app.session("salah"))
        for _ in range(8):
            with self.assertRaises(p.ApiError):
                self.app.login("ip2", {"username": "boss",
                                       "password": "x"})
        with self.assertRaises(p.ApiError) as e:
            self.app.login("ip2", {"username": "boss",
                                   "password": "password1"})
        self.assertEqual(e.exception.status, 429)

    def test_disable_revokes_session_and_delete_admin_moves_users(self):
        tok = self.app.login("ip", {"username": "toko",
                                    "password": "password2"})
        self.make(self.toko, username="milikku")
        self.app.save_admin(self.boss, {"disabled": True}, "toko")
        self.assertIsNone(self.app.session(tok))
        self.app.delete_admin(self.boss, "toko")
        self.assertEqual(self.raw("milikku")["owner"], "boss")


class QTypeSettings(Base):
    def test_catalog_97(self):
        self.assertEqual(len(self.app.qtypes), 97)
        rec = [q["name"] for q in self.app.qtypes
               if q["tier"] == "recommended"]
        self.assertEqual(rec, ["A", "SOA", "NS", "CNAME", "MX", "TXT",
                               "AAAA", "SRV", "PTR", "NULL", "SVCB",
                               "HTTPS"])
        self.assertEqual(len(rec), 12)

    def test_default_txt_and_allowed(self):
        s = self.app.get_settings()
        self.assertEqual(s["default_qtype"], "TXT")
        self.assertEqual(s["ssh_port"], 22)
        self.assertIn("NULL", s["allowed_qtypes"])
        self.assertNotIn("WKS", s["allowed_qtypes"])  # raw, tidak bawaan

    def test_update_settings_admin_only(self):
        with self.assertRaises(p.ApiError) as e:
            self.app.update_settings(self.toko, {"default_qtype": "MX"})
        self.assertEqual(e.exception.status, 403)
        # reseller tidak boleh menyentuh file/restart (manage_files mati di test)
        out = self.app.update_settings(self.boss, {
            "allowed_qtypes": ["TXT", "MX", "WKS", "AXFR"],
            "default_qtype": "MX",
        })
        self.assertEqual(out["default_qtype"], "MX")
        # Urutan mengikuti katalog (WKS sebelum MX sebelum TXT, AXFR akhir).
        self.assertEqual(out["allowed_qtypes"], ["WKS", "MX", "TXT", "AXFR"])

    def test_update_settings_validation(self):
        with self.assertRaises(p.ApiError):
            self.app.update_settings(self.boss, {"default_qtype": "NGAWUR"})
        with self.assertRaises(p.ApiError):
            # default di luar allowed
            self.app.update_settings(self.boss, {
                "allowed_qtypes": ["TXT"], "default_qtype": "MX"})
        with self.assertRaises(p.ApiError):
            self.app.update_settings(self.boss, {"allowed_qtypes": []})

    def test_token_settings(self):
        s = self.app.get_settings()
        self.assertEqual(s["mode"], "ssh")
        self.assertEqual(s["tunnel_token"], "")
        out = self.app.update_settings(self.boss, {
            "tunnel_token": "0123456789ABCDEF0123"})
        self.assertEqual(out["tunnel_token"], "0123456789abcdef0123")
        with self.assertRaises(p.ApiError):
            self.app.update_settings(self.boss,
                                     {"tunnel_token": "token-sembarangan!"})
        out2 = self.app.update_settings(self.boss, {"rotate_token": True})
        self.assertEqual(len(out2["tunnel_token"]), 32)
        self.assertNotEqual(out2["tunnel_token"], out["tunnel_token"])
        # reseller tidak boleh rotasi
        with self.assertRaises(p.ApiError) as e:
            self.app.update_settings(self.toko, {"rotate_token": True})
        self.assertEqual(e.exception.status, 403)

    def test_dispatch_qtypes_endpoint(self):
        data = p.api_dispatch(self.app, self.boss, "GET", ["qtypes"], {}, "ip")
        self.assertEqual(len(data), 97)
        self.assertEqual(data[0]["name"], "A")


if __name__ == "__main__":
    unittest.main()
