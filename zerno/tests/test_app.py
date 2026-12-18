from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app
from db import (
    DEMO_PASSWORD, REGISTRATION_EXAMPLE, REGISTRATION_EXAMPLE_PASSWORD,
    get_db, seed_registration_example,
)


class ZernoTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = {"TESTING": True, "DATABASE": Path(temporary.name) / "test.sqlite3"}
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def csrf(self, client, page):
        self.assertEqual(client.get(page).status_code, 200)
        with client.session_transaction() as browser_session:
            return browser_session["csrf"]

    def login(self, client, email, password=DEMO_PASSWORD):
        response = client.post("/login", data={
            "email": email, "password": password,
            "csrf_token": self.csrf(client, "/login"),
        })
        self.assertEqual(response.status_code, 303)

    def test_catalog_filters(self):
        response = self.client.get("/catalog?category=groats")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Гречка ядрица", response.get_data(as_text=True))
        self.assertNotIn("Ячмень цельный", response.get_data(as_text=True))
        self.assertEqual(self.client.get("/catalog?category=unknown").status_code, 404)

    def test_registration_order_and_idempotency(self):
        response = self.client.post("/register", data={
            "name": "Тестовый покупатель", "email": "buyer@example.test",
            "password": "Buyer-Demo-2026", "csrf_token": self.csrf(self.client, "/register"),
        })
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.client.get("/account").status_code, 200)

        payload = {
            "product_id": "2", "quantity": "3", "request_token": secrets.token_urlsafe(24),
            "csrf_token": self.csrf(self.client, "/order/new?product=2"),
        }
        invalid = self.client.post("/order/new", data=dict(payload, quantity="51"))
        self.assertEqual(invalid.status_code, 422)
        first = self.client.post("/order/new", data=payload)
        repeated = self.client.post("/order/new", data=payload)
        self.assertEqual(first.status_code, 303)
        self.assertEqual(first.location, repeated.location)
        changed = self.client.post("/order/new", data=dict(payload, quantity="2"))
        self.assertEqual(changed.status_code, 409)
        self.assertEqual(self.client.get(first.location).status_code, 200)
        self.assertIn("Ячмень цельный", self.client.get("/account").get_data(as_text=True))
        with self.app.app_context():
            database = get_db()
            line = database.execute(
                """SELECT quantity, unit_price FROM order_items
                   JOIN orders ON orders.id = order_items.order_id WHERE request_token = ?""",
                (payload["request_token"],),
            ).fetchall()
            self.assertEqual([tuple(item) for item in line], [(3, 690)])

    def test_duplicate_registration_diagnostic_has_limited_visibility(self):
        public_name, public_email = REGISTRATION_EXAMPLE
        with self.app.app_context():
            self.app.config["REGISTRATION_EXAMPLE_READY"] = seed_registration_example()
            database = get_db()
            with database:
                database.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    ("Другой покупатель", "duplicate@example.test", generate_password_hash(DEMO_PASSWORD)),
                )
        payload = {
            "name": "Проверка",
            "password": DEMO_PASSWORD,
            "csrf_token": self.csrf(self.client, "/register"),
        }
        diagnostic = "REGISTRATION_EMAIL_CONFLICT"
        for enabled in (False, True):
            for email in (public_email, "anna@example.test", "mikhail@example.test", "duplicate@example.test"):
                with self.subTest(diagnostic_visible=enabled, email=email):
                    self.app.config["SHOW_REGISTRATION_DIAGNOSTIC"] = enabled
                    with self.assertLogs(self.app.logger, level="WARNING") as records:
                        response = self.client.post("/register", data=dict(payload, email=email))
                    self.assertEqual(response.status_code, 422)
                    logged = records.records[0].getMessage()
                    self.assertIn(diagnostic, logged)
                    self.assertNotIn(public_name, logged)
                    reference = logged.split("Номер запроса: ", 1)[1].split(" | ", 1)[0]
                    self.assertRegex(reference, r"^[0-9a-f]{12}$")
                    body = response.get_data(as_text=True)
                    self.assertIn("Аккаунт с таким адресом уже существует.", body)
                    self.assertEqual(diagnostic in body, enabled)
                    self.assertEqual(reference in body, enabled)
                    self.assertEqual("SQLITE_CONSTRAINT_UNIQUE (2067)" in body, enabled)
                    self.assertEqual("application/x-www-form-urlencoded" in body, enabled)
                    self.assertIn("Обработка:", logged)
                    self.assertEqual(public_name in body, enabled and email == public_email)
                    self.assertNotIn("Анна", body)
                    self.assertNotIn("Михаил", body)
                    self.assertNotIn("Другой покупатель", body)
                    self.assertNotIn("UNIQUE constraint failed", body)

    def test_registration_example_is_seeded_once_and_can_sign_in(self):
        name, email = REGISTRATION_EXAMPLE
        with self.app.app_context():
            self.assertTrue(seed_registration_example())
            self.assertTrue(seed_registration_example())
            users = get_db().execute("SELECT name FROM users WHERE email = ?", (email,)).fetchall()
            self.assertEqual([user["name"] for user in users], [name])
        self.login(self.client, email, REGISTRATION_EXAMPLE_PASSWORD)
        self.assertIn(name, self.client.get("/account").get_data(as_text=True))

    def test_registration_example_updates_previous_password(self):
        _, email = REGISTRATION_EXAMPLE
        with self.app.app_context():
            seed_registration_example()
            database = get_db()
            with database:
                database.execute(
                    "UPDATE users SET password_hash = ? WHERE email = ?",
                    (generate_password_hash(DEMO_PASSWORD), email),
                )
        self.login(self.client, email)
        with self.app.app_context():
            self.assertTrue(seed_registration_example())
        self.assertEqual(self.client.get("/account").status_code, 303)
        self.login(self.client, email, REGISTRATION_EXAMPLE_PASSWORD)
        self.assertEqual(self.client.get("/account").status_code, 200)

    def test_registration_example_preserves_existing_account(self):
        _, email = REGISTRATION_EXAMPLE
        response = self.client.post("/register", data={
            "name": "Другой покупатель", "email": email, "password": DEMO_PASSWORD,
            "csrf_token": self.csrf(self.client, "/register"),
        })
        self.assertEqual(response.status_code, 303)
        with self.app.app_context():
            self.assertFalse(seed_registration_example())
        self.assertIn("Другой покупатель", self.client.get("/account").get_data(as_text=True))

    def test_order_is_visible_only_to_owner(self):
        with self.app.app_context():
            order_id = get_db().execute(
                """SELECT orders.id FROM orders JOIN users ON users.id = orders.user_id
                   WHERE users.email = ?""",
                ("anna@example.test",),
            ).fetchone()[0]
        address = f"/orders/{order_id}"
        self.assertEqual(self.client.get(address).status_code, 303)

        self.login(self.client, "anna@example.test")
        allowed = self.client.get(address)
        self.assertEqual(allowed.status_code, 200)
        self.assertIn("Пшеница цельнозерновая", allowed.get_data(as_text=True))
        self.assertEqual(allowed.headers["Cache-Control"], "no-store")

        other = self.app.test_client()
        self.login(other, "mikhail@example.test")
        refused = other.get(address)
        self.assertEqual(refused.status_code, 404)
        self.assertEqual(other.get("/orders/999999").status_code, refused.status_code)
        self.assertNotIn("Пшеница цельнозерновая", refused.get_data(as_text=True))
        history = other.get("/account").get_data(as_text=True)
        self.assertIn("Гречка ядрица", history)
        self.assertNotIn("Пшеница цельнозерновая", history)

    def test_wrong_password_and_missing_csrf(self):
        token = self.csrf(self.client, "/login")
        payload = {"email": "anna@example.test", "password": "a-wrong-password"}
        self.assertEqual(self.client.post("/login", data=payload).status_code, 400)
        payload["csrf_token"] = token
        self.assertEqual(self.client.post("/login", data=payload).status_code, 401)
        self.assertEqual(self.client.get("/account").status_code, 303)

    def test_logout_revokes_the_server_session(self):
        self.login(self.client, "anna@example.test")
        token = self.csrf(self.client, "/account")
        cookie = self.client.get_cookie("zerno_session")
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, "Lax")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout", data={"csrf_token": token}).status_code, 303)
        self.assertEqual(self.client.get("/account").status_code, 303)
        signed_out_browser = self.app.test_client()
        signed_out_browser.set_cookie("zerno_session", cookie.value)
        self.assertEqual(signed_out_browser.get("/account").status_code, 303)

    def test_loopback_and_trusted_host(self):
        self.assertEqual(self.client.get("/", base_url="http://127.0.0.1:5000").status_code, 200)
        self.assertEqual(self.client.get("/", base_url="http://example.test").status_code, 400)
        response = self.client.get("/", environ_overrides={"REMOTE_ADDR": "192.0.2.1"})
        self.assertEqual(response.status_code, 403)

    def test_seed_and_signing_key_survive_reopen(self):
        reopened = create_app(self.config)
        self.assertEqual(self.app.secret_key, reopened.secret_key)
        with reopened.app_context():
            database = get_db()
            self.assertEqual(database.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(database.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 2)
            passwords = database.execute("SELECT password_hash FROM users").fetchall()
            self.assertEqual(len(passwords), 2)
            self.assertNotEqual(passwords[0][0], passwords[1][0])
            self.assertTrue(all(row[0].startswith("scrypt:") for row in passwords))
            self.assertTrue(all(check_password_hash(row[0], DEMO_PASSWORD) for row in passwords))
