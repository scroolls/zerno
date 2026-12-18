from pathlib import Path
import secrets
import sqlite3

from flask import current_app, g
from werkzeug.security import check_password_hash, generate_password_hash


DEMO_PASSWORD = "Zerno-Demo-2026"
REGISTRATION_EXAMPLE = ("Вера Соколова", "vera@example.test")
REGISTRATION_EXAMPLE_PASSWORD = "123"

PRODUCTS = (
    (1, "Пшеница цельнозерновая", "grain", "Хозяйство «Светлый лог»",
     "Мягкая пшеница для домашнего помола, каш и выпечки.", 460, 5, "wheat.webp"),
    (2, "Ячмень цельный", "grain", "Хозяйство «Тихая долина»",
     "Цельное зерно для соложения и смесей домашнего приготовления.", 690, 10, "barley.webp"),
    (3, "Гречка ядрица", "groats", "Хозяйство «Луговой склон»",
     "Обжаренная ядрица для рассыпчатых каш и гарниров.", 860, 5, "buckwheat.webp"),
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    database = g.pop("db", None)
    if database is not None:
        database.close()


def init_db():
    Path(current_app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    database = get_db()
    database.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
    with database:
        database.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('session_key', ?)",
            (secrets.token_hex(32),),
        )
        if database.execute("SELECT 1 FROM app_settings WHERE key = 'demo_seeded'").fetchone() is None:
            seed_demo(database)
            database.execute("INSERT INTO app_settings (key, value) VALUES ('demo_seeded', '1')")
    return database.execute("SELECT value FROM app_settings WHERE key = 'session_key'").fetchone()["value"]


def seed_registration_example():
    database = get_db()
    name, email = REGISTRATION_EXAMPLE
    marker = "registration_example_user"
    lookup = """SELECT users.id, users.password_hash FROM app_settings
                JOIN users ON users.id = CAST(app_settings.value AS INTEGER)
                WHERE app_settings.key = ? AND users.email = ? AND users.name = ?"""
    parameters = (marker, email, name)
    with database:
        saved = database.execute(lookup, parameters).fetchone()
        if saved is not None:
            if not check_password_hash(saved["password_hash"], REGISTRATION_EXAMPLE_PASSWORD):
                database.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(REGISTRATION_EXAMPLE_PASSWORD), saved["id"]),
                )
                database.execute("DELETE FROM sessions WHERE user_id = ?", (saved["id"],))
            return True

        created = database.execute(
            """INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)
               ON CONFLICT (email) DO NOTHING""",
            (name, email, generate_password_hash(REGISTRATION_EXAMPLE_PASSWORD)),
        )
        if created.rowcount == 0:
            return database.execute(lookup, parameters).fetchone() is not None
        database.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)",
            (marker, str(created.lastrowid)),
        )
    return True


def seed_demo(database):
    database.executemany(
        """INSERT INTO products (id, name, category, origin, description, price, pack_kg, image)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        PRODUCTS,
    )
    examples = (
        ("Анна", "anna@example.test", 1, 2, "Принят", "-2 days"),
        ("Михаил", "mikhail@example.test", 3, 1, "Получен", "-6 days"),
    )
    for name, email, product_id, quantity, status, age in examples:
        user = database.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name, email, generate_password_hash(DEMO_PASSWORD)),
        )
        order = database.execute(
            """INSERT INTO orders (user_id, created_at, status, request_token)
               VALUES (?, datetime('now', ?), ?, ?)""",
            (user.lastrowid, age, status, secrets.token_urlsafe(24)),
        )
        database.execute(
            """INSERT INTO order_items (order_id, product_id, quantity, unit_price)
               SELECT ?, id, ?, price FROM products WHERE id = ?""",
            (order.lastrowid, quantity, product_id),
        )
