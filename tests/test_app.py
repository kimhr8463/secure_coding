import io
import re

import pytest

from app import create_app


@pytest.fixture()
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.db"), "SECRET_KEY": "test-secret"})


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path="/"):
    response = client.get(path)
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def register(client, username="tester", password="Password123"):
    return client.post("/register", data={"csrf_token": csrf(client, "/register"), "username": username, "password": password, "intro": "hello"})


def login(client, username="tester", password="Password123"):
    return client.post("/login", data={"csrf_token": csrf(client, "/login"), "username": username, "password": password})


def test_register_login_and_password_hash(app, client):
    assert register(client).status_code == 302
    assert login(client).status_code == 302
    with app.app_context():
        user = app.get_db().execute("SELECT * FROM users WHERE username=?", ("tester",)).fetchone()
        assert user["password_hash"] != "Password123"


def test_csrf_is_required(client):
    response = client.post("/register", data={"username": "bad", "password": "Password123"})
    assert response.status_code == 400


def test_product_search_escapes_wildcards(client):
    register(client)
    login(client)
    token = csrf(client, "/products/new")
    client.post("/products/new", data={"csrf_token": token, "title": "100% cotton", "price": "500", "description": "clean"})
    assert "100% cotton" in client.get("/?q=100%25").get_data(as_text=True)
    assert "100% cotton" not in client.get("/?q=_cotton").get_data(as_text=True)


def test_xss_is_escaped(client):
    register(client)
    login(client)
    token = csrf(client, "/products/new")
    client.post("/products/new", data={"csrf_token": token, "title": "<script>alert(1)</script>", "price": "1", "description": "safe"})
    html = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_transfer_is_atomic_and_rejects_overdraft(app, client):
    register(client, "sender")
    register(client, "receiver")
    login(client, "sender")
    with app.app_context():
        receiver = app.get_db().execute("SELECT id FROM users WHERE username=?", ("receiver",)).fetchone()["id"]
    token = csrf(client, f"/chat/{receiver}")
    client.post(f"/transfer/{receiver}", data={"csrf_token": token, "amount": "20000"})
    with app.app_context():
        balances = dict(app.get_db().execute("SELECT username,balance FROM users WHERE username IN ('sender','receiver')").fetchall())
        assert balances == {"receiver": 10000, "sender": 10000}
    token = csrf(client, f"/chat/{receiver}")
    client.post(f"/transfer/{receiver}", data={"csrf_token": token, "amount": "3000"})
    with app.app_context():
        balances = dict(app.get_db().execute("SELECT username,balance FROM users WHERE username IN ('sender','receiver')").fetchall())
        assert balances == {"receiver": 13000, "sender": 7000}


def test_non_admin_cannot_open_admin(client):
    register(client)
    login(client)
    assert client.get("/admin").status_code == 403


def test_profile_password_change_and_public_chat(client):
    register(client)
    login(client)
    token = csrf(client, "/mypage")
    response = client.post("/mypage", data={"csrf_token": token, "intro": "updated", "current_password": "Password123", "new_password": "Changed1234"})
    assert response.status_code == 302
    token = csrf(client, "/chat")
    client.post("/chat", data={"csrf_token": token, "message": "모두 안녕하세요"})
    assert "모두 안녕하세요" in client.get("/chat").get_data(as_text=True)
    client.post("/logout", data={"csrf_token": csrf(client)})
    assert login(client, password="Changed1234").status_code == 302


def test_image_upload_and_product_owner_management(app, client):
    register(client)
    login(client)
    png = b"\x89PNG\r\n\x1a\n" + b"test-image"
    response = client.post("/products/new", data={
        "csrf_token": csrf(client, "/products/new"), "title": "사진 상품", "price": "1000", "description": "설명",
        "image": (io.BytesIO(png), "photo.png"),
    }, content_type="multipart/form-data")
    assert response.status_code == 302
    with app.app_context():
        product = app.get_db().execute("SELECT * FROM products WHERE title=?", ("사진 상품",)).fetchone()
        assert re.fullmatch(r"[0-9a-f]{32}\.png", product["image_filename"])
        product_id = product["id"]
    response = client.post(f"/products/{product_id}/edit", data={
        "csrf_token": csrf(client, f"/products/{product_id}/edit"), "title": "수정 상품", "price": "2000", "description": "수정 설명",
    })
    assert response.status_code == 302
    response = client.post(f"/products/{product_id}/delete", data={"csrf_token": csrf(client, f"/products/{product_id}")})
    assert response.status_code == 302


def test_three_unique_reports_auto_block_user(app, client):
    with app.app_context():
        connection = app.get_db()
        for name in ("target", "reporter1", "reporter2", "reporter3"):
            connection.execute("INSERT INTO users(username,password_hash,balance) VALUES(?,?,?)", (name, "unused", 10000))
        connection.commit()
        users = {row["username"]: row["id"] for row in connection.execute("SELECT id,username FROM users")}
    for name in ("reporter1", "reporter2", "reporter3"):
        with client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = users[name]
            sess["csrf_token"] = "report-token"
        client.post("/report", data={"csrf_token": "report-token", "target_type": "user", "target_id": users["target"], "reason": "악성 사용자"})
    with app.app_context():
        target = app.get_db().execute("SELECT is_blocked FROM users WHERE id=?", (users["target"],)).fetchone()
        assert target["is_blocked"] == 1


def test_chat_list_groups_partners_and_hides_other_users_messages(app, client):
    register(client, "owner")
    register(client, "partner1")
    register(client, "partner2")
    register(client, "outsider")
    login(client, "owner")
    with app.app_context():
        connection = app.get_db()
        users = {row["username"]: row["id"] for row in connection.execute("SELECT id,username FROM users")}
        connection.execute("INSERT INTO chats(sender_id,receiver_id,message) VALUES(?,?,?)", (users["owner"], users["partner1"], "오래된 메시지"))
        connection.execute("INSERT INTO chats(sender_id,receiver_id,message) VALUES(?,?,?)", (users["partner1"], users["owner"], "파트너1 최신 메시지"))
        connection.execute("INSERT INTO chats(sender_id,receiver_id,message) VALUES(?,?,?)", (users["owner"], users["partner2"], "파트너2 메시지"))
        connection.execute("INSERT INTO chats(sender_id,receiver_id,message) VALUES(?,?,?)", (users["outsider"], users["partner1"], "남의 비밀 메시지"))
        connection.commit()
    html = client.get("/chats").get_data(as_text=True)
    assert html.count("partner1") == 1
    assert html.count("partner2") == 1
    assert "파트너1 최신 메시지" in html
    assert "오래된 메시지" not in html
    assert "남의 비밀 메시지" not in html
