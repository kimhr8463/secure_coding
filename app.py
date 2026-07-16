import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "market.db"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
REPORT_THRESHOLD = 3


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
        DATABASE=str(DB_PATH),
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_error=None):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    def init_db():
        schema = (BASE_DIR / "schema.sql").read_text(encoding="utf-8")
        db().executescript(schema)
        columns = {row["name"] for row in db().execute("PRAGMA table_info(products)")}
        if "image_filename" not in columns:
            db().execute("ALTER TABLE products ADD COLUMN image_filename TEXT")
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        admin = db().execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
        if not admin:
            password = os.environ.get("ADMIN_PASSWORD", "Admin1234!")
            db().execute(
                "INSERT INTO users(username,password_hash,intro,balance,is_admin) VALUES(?,?,?,?,1)",
                ("admin", generate_password_hash(password), "플랫폼 관리자", 100000),
            )
            db().commit()

    app.init_db = init_db
    app.get_db = db

    @app.before_request
    def load_user_and_csrf():
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        g.user = None
        if session.get("user_id"):
            g.user = db().execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
            if g.user and g.user["is_blocked"]:
                session.clear()
                flash("차단된 계정입니다.", "error")
                return redirect(url_for("login"))
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not secrets.compare_digest(request.form.get("csrf_token", ""), session["csrf_token"]):
                abort(400, "CSRF token validation failed")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": session.get("csrf_token", "")}

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("로그인이 필요합니다.", "error")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapped

    def admin_required(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not g.user["is_admin"]:
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    def clean(value, maximum):
        value = value.strip()
        if not value or len(value) > maximum:
            raise ValueError(f"1~{maximum}자로 입력해 주세요.")
        return value

    def save_image(file):
        if not file or not file.filename:
            return None
        data = file.read(1 * 1024 * 1024 + 1)
        if len(data) > 1 * 1024 * 1024:
            raise ValueError("사진은 1MB 이하여야 합니다.")
        signatures = {
            ".jpg": lambda value: value.startswith(b"\xff\xd8\xff"),
            ".png": lambda value: value.startswith(b"\x89PNG\r\n\x1a\n"),
            ".gif": lambda value: value.startswith((b"GIF87a", b"GIF89a")),
            ".webp": lambda value: value.startswith(b"RIFF") and value[8:12] == b"WEBP",
        }
        extension = Path(file.filename).suffix.lower()
        if extension == ".jpeg":
            extension = ".jpg"
        if extension not in signatures or not signatures[extension](data):
            raise ValueError("JPG, PNG, GIF, WEBP 이미지 파일만 등록할 수 있습니다.")
        filename = f"{uuid.uuid4().hex}{extension}"
        (UPLOAD_DIR / filename).write_bytes(data)
        return filename

    def delete_image(filename):
        if filename and re.fullmatch(r"[0-9a-f]{32}\.(jpg|png|gif|webp)", filename):
            (UPLOAD_DIR / filename).unlink(missing_ok=True)

    @app.route("/")
    def index():
        q = request.args.get("q", "").strip()[:100]
        sql = """SELECT p.*, u.username seller_name FROM products p JOIN users u ON u.id=p.seller_id
                 WHERE p.is_blocked=0"""
        params = []
        if q:
            sql += " AND (p.title LIKE ? ESCAPE '\\' OR p.description LIKE ? ESCAPE '\\')"
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params += [f"%{escaped}%", f"%{escaped}%"]
        sql += " ORDER BY p.created_at DESC"
        return render_template("index.html", products=db().execute(sql, params).fetchall(), q=q)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            intro = request.form.get("intro", "").strip()[:200]
            if not re.fullmatch(r"[A-Za-z0-9가-힣_]{3,20}", username):
                flash("아이디는 3~20자의 한글, 영문, 숫자, 밑줄만 가능합니다.", "error")
            elif len(password) < 10 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
                flash("비밀번호는 영문과 숫자를 포함한 10자 이상이어야 합니다.", "error")
            else:
                try:
                    db().execute("INSERT INTO users(username,password_hash,intro,balance) VALUES(?,?,?,?)",
                                 (username, generate_password_hash(password), intro, 10000))
                    db().commit()
                    flash("가입되었습니다. 로그인해 주세요.", "success")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("이미 사용 중인 아이디입니다.", "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = db().execute("SELECT * FROM users WHERE username = ?", (request.form.get("username", ""),)).fetchone()
            if not user or user["is_blocked"] or not check_password_hash(user["password_hash"], request.form.get("password", "")):
                flash("아이디 또는 비밀번호가 올바르지 않습니다.", "error")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("index"))
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/products/new", methods=["GET", "POST"])
    @login_required
    def product_new():
        if request.method == "POST":
            try:
                title = clean(request.form.get("title", ""), 100)
                description = clean(request.form.get("description", ""), 2000)
                price = int(request.form.get("price", ""))
                if not 0 <= price <= 100000000:
                    raise ValueError("가격 범위를 확인해 주세요.")
                image_filename = save_image(request.files.get("image"))
                db().execute("INSERT INTO products(title,price,description,seller_id,image_filename) VALUES(?,?,?,?,?)",
                             (title, price, description, g.user["id"], image_filename))
                db().commit()
                flash("상품이 등록되었습니다.", "success")
                return redirect(url_for("index"))
            except (ValueError, TypeError) as error:
                flash(str(error) or "입력값을 확인해 주세요.", "error")
        return render_template("product_form.html")

    @app.route("/products/<int:product_id>")
    def product_detail(product_id):
        product = db().execute("""SELECT p.*,u.username seller_name FROM products p
            JOIN users u ON u.id=p.seller_id WHERE p.id=? AND p.is_blocked=0""", (product_id,)).fetchone()
        if not product:
            abort(404)
        return render_template("product_detail.html", product=product)

    @app.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
    @login_required
    def product_edit(product_id):
        product = db().execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        if not product:
            abort(404)
        if product["seller_id"] != g.user["id"] and not g.user["is_admin"]:
            abort(403)
        if request.method == "POST":
            try:
                title = clean(request.form.get("title", ""), 100)
                description = clean(request.form.get("description", ""), 2000)
                price = int(request.form.get("price", ""))
                if not 0 <= price <= 100000000:
                    raise ValueError("가격 범위를 확인해 주세요.")
                new_image = save_image(request.files.get("image"))
                image_filename = new_image or product["image_filename"]
                db().execute("UPDATE products SET title=?,price=?,description=?,image_filename=? WHERE id=?",
                             (title, price, description, image_filename, product_id))
                db().commit()
                if new_image:
                    delete_image(product["image_filename"])
                flash("상품을 수정했습니다.", "success")
                return redirect(url_for("product_detail", product_id=product_id))
            except (ValueError, TypeError) as error:
                flash(str(error) or "입력값을 확인해 주세요.", "error")
        return render_template("product_form.html", product=product)

    @app.post("/products/<int:product_id>/delete")
    @login_required
    def product_delete(product_id):
        product = db().execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        if not product:
            abort(404)
        if product["seller_id"] != g.user["id"] and not g.user["is_admin"]:
            abort(403)
        db().execute("DELETE FROM products WHERE id=?", (product_id,))
        db().commit()
        delete_image(product["image_filename"])
        flash("상품을 삭제했습니다.", "success")
        return redirect(url_for("mypage" if not g.user["is_admin"] else "admin"))

    @app.route("/mypage", methods=["GET", "POST"])
    @login_required
    def mypage():
        if request.method == "POST":
            intro = request.form.get("intro", "").strip()
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            if len(intro) > 200:
                flash("소개는 200자 이하로 입력해 주세요.", "error")
            elif new_password and (not check_password_hash(g.user["password_hash"], current_password)):
                flash("현재 비밀번호가 올바르지 않습니다.", "error")
            elif new_password and (len(new_password) < 10 or not re.search(r"[A-Za-z]", new_password) or not re.search(r"\d", new_password)):
                flash("새 비밀번호는 영문과 숫자를 포함한 10자 이상이어야 합니다.", "error")
            else:
                db().execute("UPDATE users SET intro=? WHERE id=?", (intro, g.user["id"]))
                if new_password:
                    db().execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), g.user["id"]))
                db().commit()
                flash("프로필을 수정했습니다.", "success")
                return redirect(url_for("mypage"))
        products = db().execute("SELECT * FROM products WHERE seller_id=? ORDER BY created_at DESC", (g.user["id"],)).fetchall()
        return render_template("mypage.html", products=products)

    @app.route("/users/<int:user_id>")
    def profile(user_id):
        user = db().execute("SELECT id,username,intro,created_at FROM users WHERE id=? AND is_blocked=0", (user_id,)).fetchone()
        if not user:
            abort(404)
        products = db().execute("SELECT * FROM products WHERE seller_id=? AND is_blocked=0 ORDER BY created_at DESC", (user_id,)).fetchall()
        return render_template("profile.html", profile_user=user, products=products)

    @app.route("/chat", methods=["GET", "POST"])
    @login_required
    def public_chat():
        if request.method == "POST":
            try:
                message = clean(request.form.get("message", ""), 500)
                db().execute("INSERT INTO public_chats(sender_id,message) VALUES(?,?)", (g.user["id"], message))
                db().commit()
                return redirect(url_for("public_chat"))
            except ValueError as error:
                flash(str(error), "error")
        messages = db().execute("""SELECT c.*,u.username sender_name FROM public_chats c JOIN users u ON u.id=c.sender_id
            WHERE u.is_blocked=0 ORDER BY c.id DESC LIMIT 100""").fetchall()[::-1]
        return render_template("public_chat.html", messages=messages)

    @app.route("/chats")
    @login_required
    def chat_list():
        conversations = db().execute("""
            WITH my_messages AS (
                SELECT c.*,
                       CASE WHEN c.sender_id = ? THEN c.receiver_id ELSE c.sender_id END AS other_id
                FROM chats c
                WHERE c.sender_id = ? OR c.receiver_id = ?
            ), latest AS (
                SELECT other_id, MAX(id) AS latest_id
                FROM my_messages
                GROUP BY other_id
            )
            SELECT u.id AS other_id, u.username, u.intro,
                   m.message AS last_message, m.created_at AS last_message_at,
                   m.sender_id = ? AS sent_by_me
            FROM latest l
            JOIN my_messages m ON m.id = l.latest_id
            JOIN users u ON u.id = l.other_id
            WHERE u.is_blocked = 0
            ORDER BY m.id DESC
        """, (g.user["id"], g.user["id"], g.user["id"], g.user["id"])).fetchall()
        return render_template("chat_list.html", conversations=conversations)

    @app.route("/chat/<int:other_id>", methods=["GET", "POST"])
    @login_required
    def chat(other_id):
        other = db().execute("SELECT id,username FROM users WHERE id=? AND is_blocked=0", (other_id,)).fetchone()
        if not other or other_id == g.user["id"]:
            abort(404)
        if request.method == "POST":
            try:
                message = clean(request.form.get("message", ""), 500)
                db().execute("INSERT INTO chats(sender_id,receiver_id,message) VALUES(?,?,?)", (g.user["id"], other_id, message))
                db().commit()
                return redirect(url_for("chat", other_id=other_id))
            except ValueError as error:
                flash(str(error), "error")
        messages = db().execute("""SELECT c.*,u.username sender_name FROM chats c JOIN users u ON u.id=c.sender_id
            WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?) ORDER BY c.created_at""",
            (g.user["id"], other_id, other_id, g.user["id"])).fetchall()
        return render_template("chat.html", other=other, messages=messages)

    @app.post("/transfer/<int:receiver_id>")
    @login_required
    def transfer(receiver_id):
        try:
            amount = int(request.form.get("amount", ""))
            if amount <= 0 or amount > 100000000:
                raise ValueError
            connection = db()
            connection.execute("BEGIN IMMEDIATE")
            result = connection.execute("UPDATE users SET balance=balance-? WHERE id=? AND balance>=?", (amount, g.user["id"], amount))
            if result.rowcount != 1 or connection.execute("SELECT id FROM users WHERE id=? AND is_blocked=0", (receiver_id,)).fetchone() is None:
                connection.rollback()
                flash("잔액이 부족하거나 받을 수 없는 사용자입니다.", "error")
            else:
                connection.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, receiver_id))
                connection.execute("INSERT INTO transfers(sender_id,receiver_id,amount) VALUES(?,?,?)", (g.user["id"], receiver_id, amount))
                connection.commit()
                flash("송금이 완료되었습니다.", "success")
        except (ValueError, TypeError):
            flash("올바른 송금액을 입력해 주세요.", "error")
        return redirect(url_for("chat", other_id=receiver_id))

    @app.post("/report")
    @login_required
    def report():
        target_type = request.form.get("target_type")
        destination = url_for("index")
        try:
            target_id = int(request.form.get("target_id", ""))
            reason = clean(request.form.get("reason", ""), 300)
            if target_type not in {"user", "product"}:
                raise ValueError("신고 대상을 확인해 주세요.")
            if target_type == "user" and target_id == g.user["id"]:
                raise ValueError("자신을 신고할 수 없습니다.")
            db().execute("INSERT INTO reports(reporter_id,target_type,target_id,reason) VALUES(?,?,?,?)",
                         (g.user["id"], target_type, target_id, reason))
            report_count = db().execute("SELECT COUNT(*) FROM reports WHERE target_type=? AND target_id=?", (target_type, target_id)).fetchone()[0]
            if report_count >= REPORT_THRESHOLD:
                if target_type == "user":
                    db().execute("UPDATE users SET is_blocked=1 WHERE id=? AND is_admin=0", (target_id,))
                else:
                    db().execute("UPDATE products SET is_blocked=1 WHERE id=?", (target_id,))
            db().commit()
            flash("신고가 접수되었습니다." + (" 누적 신고로 대상이 자동 차단되었습니다." if report_count >= REPORT_THRESHOLD else ""), "success")
            destination = url_for("chat", other_id=target_id) if target_type == "user" else url_for("product_detail", product_id=target_id)
        except sqlite3.IntegrityError:
            flash("같은 대상을 중복 신고할 수 없습니다.", "error")
        except (ValueError, TypeError) as error:
            flash(str(error) or "신고 내용을 확인해 주세요.", "error")
        return redirect(destination)

    @app.route("/admin")
    @admin_required
    def admin():
        users = db().execute("SELECT id,username,balance,is_admin,is_blocked FROM users ORDER BY id").fetchall()
        products = db().execute("SELECT p.*,u.username seller_name FROM products p JOIN users u ON u.id=p.seller_id ORDER BY p.id DESC").fetchall()
        reports = db().execute("SELECT r.*,u.username reporter_name FROM reports r JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC").fetchall()
        return render_template("admin.html", users=users, products=products, reports=reports)

    @app.post("/admin/users/<int:user_id>/toggle")
    @admin_required
    def admin_toggle_user(user_id):
        if user_id == g.user["id"]:
            abort(400)
        db().execute("UPDATE users SET is_blocked=CASE is_blocked WHEN 0 THEN 1 ELSE 0 END WHERE id=? AND is_admin=0", (user_id,))
        db().commit()
        return redirect(url_for("admin"))

    @app.post("/admin/products/<int:product_id>/toggle")
    @admin_required
    def admin_toggle_product(product_id):
        db().execute("UPDATE products SET is_blocked=CASE is_blocked WHEN 0 THEN 1 ELSE 0 END WHERE id=?", (product_id,))
        db().commit()
        return redirect(url_for("admin"))

    @app.post("/admin/reports/<int:report_id>/resolve")
    @admin_required
    def admin_resolve_report(report_id):
        db().execute("UPDATE reports SET status='resolved' WHERE id=?", (report_id,))
        db().commit()
        return redirect(url_for("admin"))

    with app.app_context():
        init_db()
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
