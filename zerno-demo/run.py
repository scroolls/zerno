import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
STORES = {"shop": (5001, "model"), "protected": (5002, "protected")}
INSTANCE = ROOT / "instance"

sys.path.insert(0, str(ROOT.parent / "zerno"))
from app import create_app
from db import DEMO_PASSWORD, get_db, seed_registration_example


def fixture_client(app, email):
    client = app.test_client()
    if client.get("/login").status_code != 200:
        raise RuntimeError("Не удалось открыть форму входа.")
    with client.session_transaction() as browser_session:
        token = browser_session["csrf"]
    response = client.post("/login", data={
        "email": email,
        "password": DEMO_PASSWORD,
        "csrf_token": token,
    })
    if response.status_code != 303:
        raise RuntimeError("Не удалось войти в демонстрационный аккаунт.")
    return client


def verify_owner_check():
    # Временная база содержит только исходные фикстуры. Аккаунты и заказы зрителей
    # из запущенного магазина в проверке не используются.
    with TemporaryDirectory(prefix="zerno-check-") as directory:
        checked = create_app({"TESTING": True, "DATABASE": Path(directory) / "check.sqlite3"})
        with checked.app_context():
            fixture = get_db().execute(
                """SELECT orders.id, products.name
                   FROM orders JOIN users ON users.id = orders.user_id
                   JOIN order_items ON order_items.order_id = orders.id
                   JOIN products ON products.id = order_items.product_id
                   WHERE users.email = ? ORDER BY orders.id LIMIT 1""",
                ("anna@example.test",),
            ).fetchone()
        address = f"/orders/{fixture['id']}"
        owner = fixture_client(checked, "anna@example.test")
        other = fixture_client(checked, "mikhail@example.test")
        guest = checked.test_client()
        allowed = owner.get(address)
        refused = other.get(address)
        signed_out = guest.get(address)
        missing = other.get("/orders/999999")
        name = fixture["name"]
        rows = [
            ("Анна, владелец", allowed.status_code, 200,
             name in allowed.get_data(as_text=True)),
            ("Михаил, другой покупатель", refused.status_code, 404,
             name not in refused.get_data(as_text=True)
             and refused.get_data() == missing.get_data()),
            ("Гость без сессии", signed_out.status_code, 303,
             signed_out.location == "/login"),
        ]
    return [
        {"reader": reader, "status": status, "expected": expected,
         "passed": status == expected and body_matches}
        for reader, status, expected, body_matches in rows
    ]


def print_check():
    rows = verify_owner_check()
    for row in rows:
        result = "пройдена" if row["passed"] else f"не пройдена, ожидался {row['expected']}"
        print(f"{row['reader']}: HTTP {row['status']}, проверка {result}")
    return 0 if all(row["passed"] for row in rows) else 1


def main():
    parser = argparse.ArgumentParser(description="Локальные запуски и проверка доступа в «Зерне»")
    parser.add_argument("mode", choices=(*STORES, "check"))
    mode = parser.parse_args().mode
    if mode == "check":
        return print_check()

    port, storage = STORES[mode]
    app = create_app({
        "DATABASE": INSTANCE / f"{storage}.sqlite3",
        "SESSION_COOKIE_NAME": f"zerno_demo_{storage}",
        "SHOW_REGISTRATION_DIAGNOSTIC": mode == "shop",
    })
    with app.app_context():
        app.config["REGISTRATION_EXAMPLE_READY"] = seed_registration_example()
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
