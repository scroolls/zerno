from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
from pathlib import Path
import re
import secrets
import sqlite3
import time

from flask import (
    Flask, abort, current_app, flash, g, redirect, render_template, request, session, url_for,
)
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.security import check_password_hash, generate_password_hash

from db import REGISTRATION_EXAMPLE, close_db, get_db, init_db


CATEGORIES = {"grain": "Зерновые", "groats": "Крупы"}
SESSION_AGE = timedelta(hours=8)
EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.ASCII)
REQUEST_TOKEN = re.compile(r"[A-Za-z0-9_\-]{32}")
MAX_SQLITE_ID = 2 ** 63 - 1


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def read_integer(value, upper):
    if value and value.isascii() and value.isdecimal() and len(value) <= len(str(upper)):
        parsed = int(value)
        if 1 <= parsed <= upper:
            return parsed
    return None


def session_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def sign_in(user_id):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    database = get_db()
    with database:
        database.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        database.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (session_digest(token), user_id, now + int(SESSION_AGE.total_seconds())),
        )
    session.clear()
    session["sid"] = token


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"), code=303)
        return view(*args, **kwargs)
    return wrapped


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=Path(app.instance_path) / "zerno.sqlite3",
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_NAME="zerno_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=SESSION_AGE,
        SHOW_REGISTRATION_DIAGNOSTIC=False,
        REGISTRATION_EXAMPLE_READY=False,
    )
    if test_config is not None:
        app.config.update(test_config)
    app.teardown_appcontext(close_db)
    with app.app_context():
        app.secret_key = init_db()
    register_routes(app)
    return app


def register_routes(app):
    @app.before_request
    def prepare_request():
        g.user = None
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            abort(403)
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            expected = session.get("csrf")
            if not expected or not submitted.isascii() or not secrets.compare_digest(expected, submitted):
                abort(400)
        token = session.get("sid")
        if token:
            g.user = get_db().execute(
                """SELECT users.id, users.name, users.email
                   FROM sessions JOIN users ON users.id = sessions.user_id
                   WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
                (session_digest(token), int(time.time())),
            ).fetchone()
            if g.user is None:
                session.clear()
                if request.method == "POST":
                    abort(400)

    @app.context_processor
    def template_context():
        return {"user": g.user, "csrf_token": csrf_token(), "categories": CATEGORIES}

    @app.after_request
    def response_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def home():
        products = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
        return render_template("index.html", products=products)

    @app.get("/catalog")
    def catalog():
        category = request.args.get("category", "")
        database = get_db()
        if category and category not in CATEGORIES:
            abort(404)
        if category:
            products = database.execute(
                "SELECT * FROM products WHERE category = ? ORDER BY id", (category,),
            ).fetchall()
        else:
            products = database.execute("SELECT * FROM products ORDER BY id").fetchall()
        return render_template("catalog.html", products=products, category=category)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        return auth_page("register")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        return auth_page("login")

    @app.post("/logout")
    @login_required
    def logout():
        database = get_db()
        with database:
            database.execute("DELETE FROM sessions WHERE token_hash = ?", (session_digest(session["sid"]),))
        session.clear()
        return redirect(url_for("home"), code=303)

    @app.get("/account")
    @login_required
    def account():
        orders = get_db().execute(
            """SELECT orders.id, datetime(orders.created_at, '+3 hours') AS created_at,
                      orders.status, SUM(order_items.quantity * order_items.unit_price) AS total,
                      SUM(order_items.quantity) AS item_count, MIN(products.name) AS product_name
               FROM orders
               JOIN order_items ON order_items.order_id = orders.id
               JOIN products ON products.id = order_items.product_id
               WHERE orders.user_id = ?
               GROUP BY orders.id
               ORDER BY orders.created_at DESC, orders.id DESC""",
            (g.user["id"],),
        ).fetchall()
        return render_template("account.html", orders=orders)

    @app.route("/order/new", methods=["GET", "POST"])
    def order_new():
        if request.method == "POST":
            product_id = read_integer(request.form.get("product_id"), MAX_SQLITE_ID)
        else:
            product_id = read_integer(request.args.get("product"), MAX_SQLITE_ID)
        product = get_db().execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
        if product is None:
            abort(404)
        if g.user is None:
            return redirect(url_for("login", product=product_id), code=303)

        quantity = 1
        error = None
        token = secrets.token_urlsafe(24)
        if request.method == "POST":
            quantity = read_integer(request.form.get("quantity"), 50)
            submitted = request.form.get("request_token", "")
            if not REQUEST_TOKEN.fullmatch(submitted):
                abort(400)
            token = submitted
            if quantity is None:
                error = "Укажите от 1 до 50 упаковок."
            else:
                order_id, created = create_order(product, quantity, token)
                if created:
                    flash("Заказ оформлен.", "success")
                return redirect(url_for("order_detail", order_id=order_id), code=303)
        return render_template(
            "order_new.html", product=product, error=error, quantity=quantity or "", request_token=token,
        ), 422 if error else 200

    @app.get("/orders/<int:order_id>")
    @login_required
    def order_detail(order_id):
        if order_id > MAX_SQLITE_ID:
            abort(404)
        database = get_db()
        order = database.execute(
            """SELECT id, datetime(created_at, '+3 hours') AS created_at, status
               FROM orders WHERE id = ? AND user_id = ?""",
            (order_id, g.user["id"]),
        ).fetchone()
        if order is None:
            abort(404)
        items = database.execute(
            """SELECT products.name, products.pack_kg, order_items.quantity, order_items.unit_price,
                      order_items.quantity * order_items.unit_price AS subtotal
               FROM order_items JOIN products ON products.id = order_items.product_id
               WHERE order_items.order_id = ? ORDER BY products.id""",
            (order["id"],),
        ).fetchall()
        order = dict(order, total=sum(item["subtotal"] for item in items))
        return render_template("order.html", order=order, items=items)

    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        response = error.get_response()
        if isinstance(error, SecurityError):
            # Flask cannot build navigation URLs when host validation fails.
            response.mimetype = "text/plain"
            response.set_data("Запрос отклонён.")
            return response
        messages = {
            400: ("Не удалось обработать запрос", "Обновите страницу и повторите действие."),
            403: ("Доступ закрыт", "Сайт доступен через локальный адрес на этом компьютере."),
            404: ("Страница не найдена", "Проверьте адрес или вернитесь к списку заказов."),
            405: ("Действие недоступно", "Воспользуйтесь кнопкой на странице."),
            409: ("Заказ уже оформлен", "Для нового заказа откройте форму из каталога."),
            413: ("Слишком большой запрос", "Проверьте данные в форме и попробуйте ещё раз."),
            500: ("Не удалось загрузить страницу", "Попробуйте снова чуть позже."),
        }
        title, detail = messages.get(error.code, messages[500])
        response.set_data(render_template("error.html", code=error.code, title=title, detail=detail))
        return response


def auth_page(mode):
    form = request.form if request.method == "POST" else request.args
    return_product = read_integer(form.get("product"), MAX_SQLITE_ID)
    if return_product:
        destination = url_for("order_new", product=return_product)
    else:
        destination = url_for("account")
    if g.user is not None:
        return redirect(destination, code=303)

    values = {"email": "", "name": ""}
    error, diagnostic, example_name, status = None, None, None, 200
    if request.method == "POST":
        email = form.get("email", "").strip().lower()
        name = " ".join(form.get("name", "").split())
        password = form.get("password", "")
        values = {"email": email, "name": name}
        database = get_db()
        if mode == "register":
            status = 422
            if not (2 <= len(name) <= 60 and name.isprintable()):
                error = "Введите имя длиной от 2 до 60 символов."
            elif len(email) > 254 or not EMAIL.fullmatch(email):
                error = "Введите корректный адрес электронной почты."
            elif not 10 <= len(password) <= 128:
                error = "Пароль должен содержать от 10 до 128 символов."
            else:
                started = time.perf_counter()
                try:
                    with database:
                        cursor = database.execute(
                            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                            (name, email, generate_password_hash(password)),
                        )
                except sqlite3.IntegrityError as exc:
                    if exc.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                        raise
                    error = "Аккаунт с таким адресом уже существует."
                    # Отчёт собран из известных полей, без текста исключения и данных формы.
                    report = {
                        "Номер запроса": secrets.token_hex(6),
                        "Время UTC": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "Маршрут": "POST /register",
                        "Тип запроса": request.mimetype,
                        "Код HTTP": str(status),
                        "Событие": "REGISTRATION_EMAIL_CONFLICT",
                        "Код SQLite": f"{exc.sqlite_errorname} ({exc.sqlite_errorcode})",
                        "Транзакция": "ROLLBACK",
                        "Сеанс": "не создан",
                        "Обработка": f"{(time.perf_counter() - started) * 1000:.0f} мс",
                    }
                    current_app.logger.warning(
                        "Диагностика регистрации | %s",
                        " | ".join(f"{key}: {value}" for key, value in report.items()),
                    )
                    if current_app.config["SHOW_REGISTRATION_DIAGNOSTIC"]:
                        diagnostic = report
                        public_name, public_email = REGISTRATION_EXAMPLE
                        if email == public_email and current_app.config["REGISTRATION_EXAMPLE_READY"]:
                            example_name = public_name
                else:
                    sign_in(cursor.lastrowid)
                    return redirect(destination, code=303)
        else:
            user = None
            if len(email) <= 254 and 1 <= len(password) <= 128:
                user = database.execute(
                    "SELECT id, password_hash FROM users WHERE email = ?", (email,),
                ).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                sign_in(user["id"])
                return redirect(destination, code=303)
            error, status = "Неверная почта или пароль.", 401
    return render_template(
        "auth.html", mode=mode, error=error, diagnostic=diagnostic, example_name=example_name, values=values,
        return_product=return_product,
    ), status


def create_order(product, quantity, token):
    database = get_db()
    with database:
        cursor = database.execute(
            """INSERT INTO orders (user_id, request_token) VALUES (?, ?)
               ON CONFLICT (user_id, request_token) DO NOTHING""",
            (g.user["id"], token),
        )
        if cursor.rowcount:
            order_id = cursor.lastrowid
            database.execute(
                """INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                   VALUES (?, ?, ?, ?)""",
                (order_id, product["id"], quantity, product["price"]),
            )
            return order_id, True
        existing = database.execute(
            """SELECT orders.id, order_items.product_id, order_items.quantity
               FROM orders JOIN order_items ON order_items.order_id = orders.id
               WHERE orders.user_id = ? AND orders.request_token = ?""",
            (g.user["id"], token),
        ).fetchone()
        if existing is None or existing["product_id"] != product["id"] or existing["quantity"] != quantity:
            abort(409)
        return existing["id"], False


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
