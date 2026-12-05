# -*- coding: utf-8 -*-
"""自建靶场 - 已修复版本 (演示"挖掘 -> 修改"闭环)

与 lab/app.py 同源, 但已修复全部已知漏洞:
  1. 反射型 XSS       -> markupsafe.escape 输出转义
  2. SQL 注入(两处)    -> 参数化查询(占位符 ?)
  3. 未授权访问        -> session 登录校验
  4. 敏感文件泄露      -> 删除 .env / .git/config / secret / 敏感 robots 路由
  5. 缺少安全响应头    -> after_request 统一注入
  6. 服务器版本泄露    -> 移除 Server 头
"""
import os
import sqlite3
from flask import Flask, request, render_template_string, session, redirect, url_for
from markupsafe import escape

app = Flask(__name__)
app.secret_key = os.urandom(24)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    c.execute("DELETE FROM users")
    c.execute("INSERT INTO users (username, password) VALUES ('admin', 'admin123')")
    c.execute("INSERT INTO users (username, password) VALUES ('vesper', 'hunter2024')")
    conn.commit()
    conn.close()


init_db()


@app.after_request
def add_security_headers(resp):
    # 修复5: 注入安全响应头
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
    # 修复6: 隐藏服务器指纹
    resp.headers.pop("Server", None)
    return resp


@app.route("/")
def index():
    return render_template_string("""
    <h1>自建靶场(已修复) - 首页</h1>
    <ul>
      <li><a href="/search?q=hello">/search?q=</a></li>
      <li><a href="/user?id=1">/user?id=</a></li>
      <li><a href="/login">/login</a></li>
      <li><a href="/admin">/admin(需登录)</a></li>
    </ul>
    """)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # 修复1: 输出转义, 防止反射型 XSS
    return "<h1>搜索: %s</h1>" % escape(q)


@app.route("/user")
def user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # 修复2: 参数化查询, 防止 SQL 注入
    c.execute("SELECT id, username, password FROM users WHERE id=?", (uid,))
    rows = c.fetchall()
    conn.close()
    html = "<h1>用户信息</h1>"
    for r in rows:
        html += "<p>id=%s username=%s password=%s</p>" % (
            escape(str(r[0])), escape(r[1]), escape(r[2]),
        )
    return html


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        # 修复3: 参数化查询, 防止 SQL 注入
        c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
        row = c.fetchone()
        conn.close()
        if row:
            session["username"] = row[1]
            return redirect(url_for("admin"))
        msg = "用户名或密码错误"
    return render_template_string("""
    <h1>登录</h1>
    <form method="POST">
      <input name="username" placeholder="用户名"><br>
      <input name="password" placeholder="密码"><br>
      <button type="submit">登录</button>
    </form>
    <p>{{ msg }}</p>
    """, msg=msg)


@app.route("/admin")
def admin():
    # 修复4: 登录校验, 防止未授权访问
    if "username" not in session:
        return redirect(url_for("login"))
    return "<h1>后台管理</h1><p>已登录: %s</p>" % escape(session["username"])


if __name__ == "__main__":
    print("=" * 50)
    print("自建靶场(已修复) 已启动: http://127.0.0.1:5001")
    print("=" * 50)
    app.run(host="127.0.0.1", port=5001, debug=False)
