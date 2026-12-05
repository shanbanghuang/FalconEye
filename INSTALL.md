# 零基础装环境教程（照着做就行）

> 给第一次用 Python 的人。**一步一步来，每一步都告诉你：在哪里点、敲什么、看到什么算成功。**
> 不需要管理员权限、不需要 Docker。

---

## 第 1 步：下载 Python（先给网址）

打开浏览器，访问这个网址：

```
https://www.python.org/downloads/windows/
```

进去后点黄色按钮 **Download Python 3.x.x**，下载一个 `.exe` 安装包。

> 国内下载慢的话，用这个镜像网址（进去选最新版本下载）：
> `https://mirrors.tuna.tsinghua.edu.cn/python/` 或 `https://mirrors.huaweicloud.com/python/`

---

## 第 2 步：安装 Python（点开装好的安装包）

1. 双击第 1 步下载的 `.exe` 安装包。
2. **关键**：把安装窗口最下面的 **`Add Python to PATH`** 勾上（不勾后面会报错）。
3. 点 **`Install Now`**，等它装完。
4. 验证：按 `Win + R` → 输入 `cmd` 回车 → 在黑框里敲 `python --version` 回车，看到 `Python 3.x.x` 就装好了。

---

## 第 3 步：解压项目

把收到的 `security-lab.zip` 解压，得到一个 `security-lab` 文件夹（里面有 `run.py`、`README.md`、`INSTALL.md` 等文件）。

记住它放在哪，比如 `D:\security-lab`。

---

## 第 4 步：打开命令行（定位到项目文件夹）

1. 双击打开 `security-lab` 文件夹。
2. 点一下文件夹**顶部的地址栏**（那条显示路径的白框），删掉里面的字，输入 `cmd`，按回车。
3. 弹出一个黑框，命令行就"站在"项目文件夹里了。

---

## 第 5 步：敲命令，自动装环境（自动创建虚拟环境）

在黑框里敲这一条命令，按回车：

```bash
python run.py setup
```

它会**自动**做这些事（不用你管）：
1. 自动创建虚拟环境（项目里生成一个 `venv` 文件夹，依赖都装这里，不污染系统）；
2. 自动安装 `requests`（发请求用）；
3. 自动安装 `flask`（靶场用）、`sqlmap`、`dirsearch`（增强工具）。

看到这行字就代表**装好了**：

```
[+] 环境准备完成!
```

> 下载慢/卡住：先敲 `python -m pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple` 换国内源，再重跑一次上面那条命令。

---

## 第 6 步：跑起来看效果

```bash
# 一键演示：自动启动靶场 → 扫 8 类漏洞 → 生成报告 → 自动关闭
python run.py demo

# 或者单独启动靶场，浏览器打开 http://127.0.0.1:5000
python run.py lab
```

报告生成在 `falconeye/reports/demo_*` 里，每个子文件夹有个 `report.html`，双击就能看。

---

## 常见问题（FAQ）

**1. 提示 `'python' 不是内部或外部命令`**
→ 第 2 步没勾 `Add Python to PATH`。重跑安装包，选 `Modify`，把那个勾勾上再装。

**2. 下载依赖很慢 / 卡住**
→ 换清华镜像（见第 5 步的提示），再重跑 `python run.py setup`。

**3. 端口 5000 被占用**
→ 关掉占用程序，或改 `lab/app.py` 最后一行里的 `5000` 为其他数字。

**4. macOS / Linux**
→ 步骤一样，只是命令行用系统自带的"终端"。Python 从官网或包管理器装。

---

## 合规提醒

本工具**仅用于测试你已获得明确授权的目标**。未经授权扫描他人系统属于违法行为（刑法第 285 条）。
