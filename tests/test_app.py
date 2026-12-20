import os, re, tempfile, time, unittest
from app import create_app

PW = "Tr0ub4dor&3xyz"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app({"TESTING": True, "SESSION_COOKIE_SECURE": False,
                               "DATABASE": os.path.join(self.tmp.name, "t.db")})

    def tearDown(self):
        self.tmp.cleanup()

    def tok(self, c, page):
        return re.search(r'name="csrf_token" value="([^"]+)"', c.get(page).get_data(as_text=True)).group(1)

    def post(self, c, path, page="/login", **data):
        data["csrf_token"] = self.tok(c, page)
        return c.post(path, data=data)

    def user(self, name="alice", pw=PW):
        c = self.app.test_client()
        self.post(c, "/register", "/register", username=name, password=pw)
        self.post(c, "/login", username=name, password=pw)
        return c

    def add(self, c, body):
        return self.post(c, "/notes", "/notes", body=body)


class Controls(Base):
    def test_c1_password_hashed(self):                                   # C1
        self.user()
        import sqlite3
        h = sqlite3.connect(self.app.config["DATABASE"]).execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertNotIn(PW, h)
        self.assertTrue(h.startswith(("scrypt:", "pbkdf2:")))

    def test_c2_sql_injection_login(self):                               # C2
        self.user()
        c = self.app.test_client()
        r = self.post(c, "/login", username="' OR '1'='1' --", password="x")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c.get("/notes").status_code, 302)

    def test_c3_xss_rendered_as_text(self):                              # C3
        c = self.user()
        self.add(c, "<script>alert(1)</script>")
        html = c.get("/notes").get_data(as_text=True)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert", html)

    def test_c4_session_rotated_and_logout(self):                        # C4
        c = self.user()
        self.assertEqual(c.get("/notes").status_code, 200)
        self.post(c, "/logout", "/notes")
        self.assertEqual(c.get("/notes").status_code, 302)

    def test_c4_idle_timeout(self):
        c = self.user()
        with c.session_transaction() as s:
            s["last"] -= 1000
        self.assertEqual(c.get("/notes").status_code, 302)

    def test_c4_cookie_flags(self):
        app = create_app({"TESTING": True, "DATABASE": os.path.join(self.tmp.name, "s.db")})
        cookie = app.test_client().get("/login").headers.get("Set-Cookie", "")
        for flag in ("HttpOnly", "Secure", "SameSite=Lax"):
            self.assertIn(flag, cookie)

    def test_c4_password_change_invalidates_other_sessions(self):
        a = self.user()
        b = self.app.test_client()
        self.post(b, "/login", username="alice", password=PW)
        self.assertEqual(b.get("/notes").status_code, 200)
        self.post(a, "/account/password", "/account", current=PW, new="N3w-Passw0rd!!")
        self.assertEqual(b.get("/notes").status_code, 302)
        self.assertEqual(a.get("/notes").status_code, 200)

    def test_c5_idor_edit_delete_pin_export(self):                       # C5
        a, b = self.user("alice"), self.user("bobby")
        self.add(a, "alice secret")
        for path in ("/notes/1/edit", "/notes/1/delete", "/notes/1/pin"):
            r = self.post(b, path, "/notes", body="hacked") if "edit" in path else self.post(b, path, "/notes")
            self.assertEqual(r.status_code, 404, path)
        self.assertEqual(b.get("/notes/1/edit").status_code, 404)
        self.assertEqual(self.post(b, "/export", "/account").get_data(as_text=True).strip(), "[]")
        self.assertIn("alice secret", a.get("/notes").get_data(as_text=True))

    def test_c6_validation(self):                                        # C6
        c = self.app.test_client()
        for u, p in (("ab", PW), ("bad name!", PW), ("gooduser", "short")):
            self.post(c, "/register", "/register", username=u, password=p)
        self.assertEqual(self.post(c, "/register", "/register", username="gooduser2", password=PW,
                                   admin="1").status_code, 400)          # unexpected field
        c2 = self.user("carol")
        self.add(c2, "x" * 501)
        self.assertIn("No notes found", c2.get("/notes").get_data(as_text=True))

    def test_c7_generic_errors(self):                                    # C7
        r = self.app.test_client().get("/nope")
        self.assertEqual(r.status_code, 404)
        self.assertNotIn("Traceback", r.get_data(as_text=True))
        self.assertFalse(self.app.debug)
        with self.assertRaises(RuntimeError):
            create_app()

    def test_c8_lockout_and_no_enumeration(self):                        # C8
        self.user()
        c = self.app.test_client()
        msgs = {self.post(c, "/login", username=u, password="wrong").get_data(as_text=True).count("Invalid username or password.")
                for u in ("alice", "ghostuser")}
        self.assertEqual(msgs, {1})
        for _ in range(5):
            self.post(c, "/login", username="alice", password="wrong")
        self.assertEqual(self.post(c, "/login", username="alice", password=PW).status_code, 429)

    def test_c9_csrf_rejected(self):                                     # C9
        c = self.user()
        self.assertEqual(c.post("/notes", data={"body": "x"}).status_code, 400)
        self.assertEqual(c.post("/notes/1/delete", data={"csrf_token": "bad"}).status_code, 400)
        self.assertEqual(c.get("/logout").status_code, 405)

    def test_c10_headers(self):                                          # C10
        app = create_app({"TESTING": True, "DATABASE": os.path.join(self.tmp.name, "h.db")})
        h = app.test_client().get("/login").headers
        for k in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                  "Permissions-Policy", "Cross-Origin-Opener-Policy", "Strict-Transport-Security"):
            self.assertIn(k, h)
        self.assertEqual(h["Cache-Control"], "no-store")
        self.assertNotIn("unsafe-inline", h["Content-Security-Policy"])

    def test_c11_password_policy(self):                                  # C11
        c = self.app.test_client()
        self.post(c, "/register", "/register", username="dave", password="password123")
        self.post(c, "/register", "/register", username="erin", password="xxerinxx99")
        self.post(c, "/login", username="dave", password="password123")
        self.assertEqual(c.get("/notes").status_code, 302)
        self.post(c, "/login", username="erin", password="xxerinxx99")
        self.assertEqual(c.get("/notes").status_code, 302)   # contains username -> never registered

    def test_search_wildcards_and_pagination(self):
        c = self.user()
        for i in range(12):
            self.add(c, f"note {i}")
        self.add(c, "100% done")
        self.add(c, "plain")
        self.assertIn("100% done", c.get("/notes?q=%25").get_data(as_text=True))
        self.assertNotIn("plain", c.get("/notes?q=%25").get_data(as_text=True))
        self.assertNotIn("plain", c.get("/notes?q=_____").get_data(as_text=True))
        self.assertIn("note 0", c.get("/notes?page=2").get_data(as_text=True))
        for bad in ("0", "abc", "99999", "-1"):
            self.assertEqual(c.get(f"/notes?page={bad}").status_code, 400)

    def test_pin_export_delete_account(self):
        c = self.user()
        self.add(c, "first")
        self.add(c, "second")
        self.post(c, "/notes/1/pin", "/notes")
        self.assertLess(c.get("/notes").get_data(as_text=True).index("first"),
                        c.get("/notes").get_data(as_text=True).index("second"))
        r = self.post(c, "/export", "/account")
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.assertIn("first", r.get_data(as_text=True))
        self.post(c, "/account/delete", "/account", password=PW)
        self.assertEqual(c.get("/notes").status_code, 302)

    def test_health_and_security_txt(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/healthz").get_json(), {"status": "ok"})
        self.assertIn("Contact:", c.get("/.well-known/security.txt").get_data(as_text=True))

    def test_c12_audit_log(self):                                        # C12
        with self.assertLogs("audit", level="INFO") as cm:
            self.post(self.app.test_client(), "/login", username="nobody", password="SecretPw123")
        self.assertTrue(any("login_failure" in m for m in cm.output))
        self.assertFalse(any("SecretPw123" in m for m in cm.output))


if __name__ == "__main__":
    unittest.main()
