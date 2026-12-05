# -*- coding: utf-8 -*-
"""自建靶场 (Intentional Vulnerable App)

一个刻意内置多种经典 Web 漏洞的 Flask 应用, 供 FalconEye 扫描与手动练习使用。
仅限本地运行, 严禁部署到公网。

内置漏洞清单:
  1. 反射型 XSS      /search?q=...
  2. SQL 注入(GET)   /user?id=...
  3. SQL 注入(POST)  /login
  4. 未授权访问      /admin
  5. 目录浏览        /files/
  6. 目录遍历/任意读 /files/<path>
  7. 敏感文件泄露    /.env  /robots.txt  /.git/config
  8. 命令注入        /ping?host=...
  9. SSRF            /fetch?url=...
 10. 路径穿越        /view?file=...
 11. RFI/LFI 文件包含 /include?page=...
 12. 文件上传无校验   /upload
 13. 反射型 XSS(POST) /feedback
 14. 缺少安全响应头 / Server 版本泄露 (默认即存在)
 15. 开放重定向      /redirect?url=...
 16. SSTI 模板注入   /render?template=...
 17. CORS 配置错误   /api/data (反射任意 Origin)
 18. JSONP 泄露      /api/data?callback=...
 19. CSRF 缺失       /transfer (POST 表单无 token)
 20. XXE             /parse?xml=...
"""
import os
import sqlite3
import requests
from flask import Flask, request, render_template_string, Response, redirect

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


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


@app.route("/")
def index():
    return render_template_string("""
    <h1>自建靶场 - 首页</h1>
    <ul>
      <li><a href="/search?q=hello">/search?q= (反射型 XSS)</a></li>
      <li><a href="/user?id=1">/user?id= (SQL 注入 GET)</a></li>
      <li><a href="/login">/login (SQL 注入 POST)</a></li>
      <li><a href="/admin">/admin (未授权访问)</a></li>
      <li><a href="/files/">/files/ (目录浏览)</a></li>
      <li><a href="/ping?host=127.0.0.1">/ping?host= (命令注入)</a></li>
      <li><a href="/fetch?url=http://example.com">/fetch?url= (SSRF)</a></li>
      <li><a href="/view?file=notes.txt">/view?file= (路径穿越)</a></li>
      <li><a href="/include?page=notes.txt">/include?page= (RFI/LFI)</a></li>
      <li><a href="/upload">/upload (文件上传)</a></li>
      <li><a href="/feedback">/feedback (POST XSS 表单)</a></li>
      <li><a href="/redirect?url=/">/redirect?url= (开放重定向)</a></li>
      <li><a href="/render?template=hello">/render?template= (SSTI)</a></li>
      <li><a href="/api/data">/api/data (CORS + JSONP)</a></li>
      <li><a href="/transfer">/transfer (CSRF 缺失)</a></li>
      <li><a href="/parse?xml=x">/parse?xml= (XXE)</a></li>
    </ul>
    """)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # 漏洞1: 反射型 XSS, 未做任何 HTML 编码
    return "<h1>搜索: %s</h1>" % q


@app.route("/user")
def user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # 漏洞2: SQL 注入, 字符串拼接
    query = "SELECT id, username, password FROM users WHERE id=%s" % uid
    try:
        c.execute(query)
        rows = c.fetchall()
    except Exception as e:
        conn.close()
        return "SQL 错误: %s" % e
    conn.close()
    html = "<h1>用户信息</h1>"
    for r in rows:
        html += "<p>id=%s username=%s password=%s</p>" % r
    return html


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        # 漏洞3: SQL 注入, 字符串拼接
        query = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (username, password)
        try:
            c.execute(query)
            row = c.fetchone()
        except Exception as e:
            msg = "SQL 错误: %s" % e
            row = None
        conn.close()
        if row:
            msg = "登录成功, 欢迎 %s" % row[1]
        else:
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
    # 漏洞4: 未授权访问
    return "<h1>后台管理</h1><p>这里是敏感后台, 无需登录即可访问(未授权访问漏洞)</p>"


@app.route("/files/")
def list_files():
    # 漏洞5: 目录浏览
    try:
        items = os.listdir(FILES_DIR)
    except Exception:
        items = []
    html = "<h1>Index of /files/</h1><ul>"
    for it in items:
        html += '<li><a href="/files/%s">%s</a></li>' % (it, it)
    html += "</ul>"
    return html


@app.route("/files/<path:filename>")
def read_file(filename):
    # 漏洞6: 未校验路径, 存在目录遍历(可尝试 ../../app.py)
    full = os.path.join(FILES_DIR, filename)
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as f:
            return "<pre>%s</pre>" % f.read()
    except Exception as e:
        return "读取失败: %s" % e


@app.route("/ping", methods=["GET", "POST"])
def ping():
    # 漏洞8: 命令注入, 直接拼接系统命令
    host = request.values.get("host", "127.0.0.1")
    cmd = "ping -n 1 " + host
    try:
        out = os.popen(cmd).read()
    except Exception as e:
        out = str(e)
    return "<pre>%s</pre>" % out


@app.route("/fetch", methods=["GET", "POST"])
def fetch():
    # 漏洞9: SSRF, 服务端直接请求用户提供的 URL
    url = request.values.get("url", "")
    if not url:
        return "no url"
    try:
        r = requests.get(url, timeout=5)
        return "<pre>%s</pre>" % r.text[:500]
    except Exception as e:
        return "请求失败: %s" % e


@app.route("/view", methods=["GET", "POST"])
def view():
    # 漏洞10: 路径穿越/任意文件读取
    fname = request.values.get("file", "")
    full = os.path.join(FILES_DIR, fname)
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as f:
            return "<pre>%s</pre>" % f.read()
    except Exception as e:
        return "读取失败: %s" % e


@app.route("/include", methods=["GET", "POST"])
def include():
    # 漏洞11: 文件包含(RFI/LFI)
    page = request.values.get("page", "")
    if page.startswith("http://") or page.startswith("https://"):
        # RFI: 远程包含
        try:
            r = requests.get(page, timeout=5)
            return "<pre>%s</pre>" % r.text[:500]
        except Exception as e:
            return "包含失败: %s" % e
    # LFI: 本地包含
    full = os.path.join(FILES_DIR, page)
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as f:
            return "<pre>%s</pre>" % f.read()
    except Exception as e:
        return "读取失败: %s" % e


@app.route("/upload", methods=["GET", "POST"])
def upload():
    # 漏洞12: 文件上传无校验(任意类型 + 未重命名)
    if request.method == "POST":
        f = request.files.get("file")
        if f:
            save_path = os.path.join(FILES_DIR, f.filename)
            f.save(save_path)
            return '上传成功: <a href="/files/%s">/files/%s</a>' % (f.filename, f.filename)
        return "未选择文件"
    return '''<form method="POST" enctype="multipart/form-data">
      <input type="file" name="file"><br>
      <button type="submit">上传</button>
    </form>'''


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    # 漏洞13: 反射型 XSS(POST), 未编码
    if request.method == "POST":
        name = request.form.get("name", "")
        message = request.form.get("message", "")
        return "<h1>感谢反馈, %s</h1><p>%s</p>" % (name, message)
    return '''<form method="POST">
      <input name="name" placeholder="姓名"><br>
      <textarea name="message" placeholder="留言"></textarea><br>
      <button type="submit">提交</button>
    </form>'''


@app.route("/.env")
def dotenv():
    # 漏洞7a: 环境变量泄露
    return "DB_HOST=localhost\nDB_USER=root\nDB_PASSWORD=toor123\nSECRET_KEY=supersecretkey\n"


@app.route("/.git/config")
def git_config():
    # 漏洞7b: Git 配置泄露
    return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"


@app.route("/robots.txt")
def robots():
    # 漏洞7c: robots 暴露隐藏路径
    return "User-agent: *\nDisallow: /secret\nDisallow: /admin\n"


@app.route("/redirect", methods=["GET", "POST"])
def redirect_me():
    # 漏洞15: 开放重定向, 直接跳转到用户提供的 URL
    url = request.values.get("url", "/")
    return redirect(url)


@app.route("/render", methods=["GET", "POST"])
def render_tpl():
    # 漏洞16: SSTI, 用户输入直接进入模板渲染
    tpl = request.values.get("template", "")
    return render_template_string("渲染结果: " + tpl)


@app.route("/api/data", methods=["GET"])
def api_data():
    # 漏洞17/18: CORS 配置错误(反射任意 Origin) + JSONP 敏感信息泄露
    data = '{"username":"admin","email":"admin@example.com","phone":"13800138000","password":"admin123"}'
    callback = request.args.get("callback", "")
    if callback:
        resp = Response("%s(%s)" % (callback, data), mimetype="application/javascript")
    else:
        resp = Response(data, mimetype="application/json")
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    # 漏洞19: CSRF 防护缺失(转账表单无 token)
    if request.method == "POST":
        amount = request.form.get("amount", "0")
        return "<h1>转账成功 %s 元</h1>" % amount
    return '''<h1>转账</h1>
    <form method="POST">
      <input name="amount" placeholder="金额"><br>
      <button type="submit">确认转账</button>
    </form>'''


@app.route("/parse", methods=["GET", "POST"])
def parse_xml():
    # 漏洞20: XXE, 解析 XML 时未禁用外部实体
    xml = request.values.get("xml", "")
    if not xml:
        return "请通过 xml 参数传入 XML"
    try:
        from lxml import etree
        parser = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)
        root = etree.fromstring(xml.encode("utf-8"), parser)
        return "解析结果: " + etree.tostring(root).decode("utf-8", errors="ignore")
    except Exception as e:
        return "解析失败: %s" % e


@app.route("/secret")
def secret():
    return "FLAG{local_lab_hacked_by_falconeye}"


if __name__ == "__main__":
    print("=" * 50)
    print("自建靶场已启动: http://127.0.0.1:5000")
    print("=" * 50)
    app.run(host="127.0.0.1", port=5000, debug=False)
