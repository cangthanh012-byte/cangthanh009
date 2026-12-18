# -*- coding: utf-8 -*-
"""
QUASAR Key Server - full (Admin + Orders + Remote Config PC sync + Mobile QR Menu)
------------------------------------------------------------------------------
Chạy:
    pip install flask werkzeug psycopg2-binary
    python key_server_3.py
"""

import os
import io
import csv
import json
import time
import uuid
import secrets
import logging
import threading
from datetime import timedelta

from werkzeug.security import generate_password_hash, check_password_hash
from flask import (Flask, request, jsonify, render_template_string, session,
                   redirect, url_for, Response)

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("quasar")

# --------------------------------------------------------------------------- #
# Cấu hình
# --------------------------------------------------------------------------- #

SECRET_FILE = "secret_key.txt"


def _get_secret_key():
    env = os.environ.get("SECRET_KEY", "").strip()
    if env:
        return env
    if os.path.exists(SECRET_FILE):
        try:
            with open(SECRET_FILE, "r", encoding="utf-8") as f:
                v = f.read().strip()
            if v:
                return v
        except OSError:
            pass
    v = secrets.token_hex(32)
    try:
        with open(SECRET_FILE, "w", encoding="utf-8") as f:
            f.write(v)
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return v


app = Flask(__name__)
app.secret_key = _get_secret_key()
app.permanent_session_lifetime = timedelta(days=7)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_FILE = "keys_db.json"
DB_LOCK = threading.Lock()
STATE_LOCK = threading.RLock()

ADMIN_USER = os.environ.get("ADMIN_USER", "cang2008")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "Tcang2008@")
ADMIN_FILE = "admin_cfg.json"
ADMIN_LOCK = threading.Lock()
MIN_PASS_LEN = 8

DURATION_MAP = {
    "24h": 24 * 3600,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
    "perm": None,
}

AIM_KEYS_ALL = [
    {"vk": 1, "hex": "0x01", "name": "Chuột Trái"},
    {"vk": 2, "hex": "0x02", "name": "Chuột Phải"},
    {"vk": 4, "hex": "0x04", "name": "Chuột Giữa"},
    {"vk": 5, "hex": "0x05", "name": "Chuột Phụ 1"},
    {"vk": 6, "hex": "0x06", "name": "Chuột Phụ 2"},
    {"vk": 16, "hex": "0x10", "name": "Shift"},
    {"vk": 17, "hex": "0x11", "name": "Ctrl"},
    {"vk": 18, "hex": "0x12", "name": "Alt"},
    {"vk": 69, "hex": "0x45", "name": "E"},
    {"vk": 70, "hex": "0x46", "name": "F"},
    {"vk": 81, "hex": "0x51", "name": "Q"},
]
AIM_KEY_MAP = {x["vk"]: x["name"] for x in AIM_KEYS_ALL}

DEFAULT_REMOTE_CFG = {
    "master_enable": True,
    "aim_key_custom_vk": 6,
    "aim_key_custom_name": "Chuột Phụ 2",
    "aim_key_mode": "Tùy chỉnh",
    "aim_position": "Đầu",
    "pov_radius": 85.0,
    "pov_detect_mult": 1.65,
    "pov_detect_y_scale": 1.25,
    "sticky_out_pov_px": 160.0,
    "eye_crop_ratio": 0.65,
    "yolo_conf": 0.05,
    "yolo_iou": 0.35,
    "aim_speed": 5.0,
    "smooth": 0.06,
    "deadzone": 0.35,
    "lock_zone": 1.5,
    "velocity_predict": 1.05,
    "y_gain_scale": 1.05,
    "y_smooth_factor": 0.55,
    "aim_only_when_firing": True,
    "fast_aim_when_firing": True,
    "y_axis_lock_enable": True,
    "stable_y_enable": True,
    "anti_jitter_enable": True,
    "hard_sticky_enable": True,
    "osks_enable": True,
    "noricoi_enable": False,
}

# --------------------------------------------------------------------------- #
# Rate limit đăng nhập
# --------------------------------------------------------------------------- #

LOGIN_FAILS = {}
LOGIN_MAX_FAIL = 6
LOGIN_WINDOW = 300


def _client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _login_rate_ok(ip):
    now = time.time()
    arr = [t for t in LOGIN_FAILS.get(ip, []) if now - t < LOGIN_WINDOW]
    LOGIN_FAILS[ip] = arr
    return len(arr) < LOGIN_MAX_FAIL


def _login_record_fail(ip):
    LOGIN_FAILS.setdefault(ip, []).append(time.time())


def _login_clear(ip):
    LOGIN_FAILS.pop(ip, None)


# --------------------------------------------------------------------------- #
# Storage: PostgreSQL hoặc JSON
# --------------------------------------------------------------------------- #

def _use_pg():
    return bool(DATABASE_URL and psycopg2 is not None)


def _pg_conn():
    sslmode = "require" if ("localhost" not in DATABASE_URL and "127.0.0.1" not in DATABASE_URL) else "prefer"
    return psycopg2.connect(DATABASE_URL, sslmode=sslmode)


def init_storage():
    if not _use_pg():
        return
    with DB_LOCK:
        with _pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS app_state (
                        k TEXT PRIMARY KEY,
                        v JSONB NOT NULL,
                        updated_at DOUBLE PRECISION NOT NULL
                    )
                """)
            conn.commit()


def _pg_get_json(key_name, default_val):
    init_storage()
    with DB_LOCK:
        with _pg_conn() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT v FROM app_state WHERE k = %s", (key_name,))
                row = cur.fetchone()
                return row["v"] if row else default_val


def _pg_set_json(key_name, val):
    init_storage()
    payload = json.dumps(val, ensure_ascii=False)
    now = time.time()
    with DB_LOCK:
        with _pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO app_state (k, v, updated_at)
                    VALUES (%s, %s::jsonb, %s)
                    ON CONFLICT (k) DO UPDATE
                    SET v = EXCLUDED.v, updated_at = EXCLUDED.updated_at
                """, (key_name, payload, now))
            conn.commit()


def load_db():
    if _use_pg():
        try:
            data = _pg_get_json("keys_db", {"keys": {}, "remotes": {}})
            if not isinstance(data, dict):
                return {"keys": {}, "remotes": {}}
            data.setdefault("keys", {})
            data.setdefault("remotes", {})
            return data
        except Exception as e:
            logger.warning("Đọc PostgreSQL thất bại: %s", e)
            return {"keys": {}, "remotes": {}}

    with DB_LOCK:
        if not os.path.exists(DB_FILE):
            return {"keys": {}, "remotes": {}}
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                data.setdefault("keys", {})
                data.setdefault("remotes", {})
                return data
        except Exception as e:
            logger.warning("Đọc file JSON thất bại: %s", e)
            return {"keys": {}, "remotes": {}}


def save_db(data):
    if _use_pg():
        _pg_set_json("keys_db", data)
        return

    with DB_LOCK:
        tmp = DB_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        os.replace(tmp, DB_FILE)


def _mutate_db(handler):
    with STATE_LOCK:
        db = load_db()
        res = handler(db)
        save_db(db)
        return res


def _load_admin_hash():
    if _use_pg():
        try:
            cfg = _pg_get_json("admin_cfg", {})
            h = cfg.get("pass_hash") if isinstance(cfg, dict) else None
            return h if isinstance(h, str) and h else None
        except Exception:
            return None

    with ADMIN_LOCK:
        try:
            with open(ADMIN_FILE, "r", encoding="utf-8") as f:
                h = json.load(f).get("pass_hash")
                return h if isinstance(h, str) and h else None
        except Exception:
            return None


def _save_admin_hash(pw_hash):
    if _use_pg():
        _pg_set_json("admin_cfg", {"pass_hash": pw_hash, "updated_at": time.time()})
        return

    with ADMIN_LOCK:
        tmp = ADMIN_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"pass_hash": pw_hash, "updated_at": time.time()}, f)
        os.replace(tmp, ADMIN_FILE)


def verify_admin_password(pw):
    pw_hash = _load_admin_hash()
    if pw_hash:
        return check_password_hash(pw_hash, pw)
    return secrets.compare_digest(pw.encode("utf-8"), ADMIN_PASS.encode("utf-8"))


def generate_key_code(prefix="SISEN"):
    raw = secrets.token_hex(4).upper()
    return f"{prefix}-{raw[:4]}-{raw[4:]}"


def generate_order_code(db):
    while True:
        oc = "DH-" + secrets.token_hex(3).upper()
        if not any(k.get("order_code") == oc for k in db["keys"].values()):
            return oc


def _coerce_val(cur, val):
    if isinstance(cur, bool):
        if isinstance(val, bool):
            return val
        return str(val).lower() in ("true", "1", "yes", "on")
    if isinstance(cur, int) and not isinstance(cur, bool):
        return int(float(val))
    if isinstance(cur, float):
        return float(val)
    return str(val)


def _apply_remote_patch(cfg, patch):
    merged = DEFAULT_REMOTE_CFG.copy()
    merged.update(cfg or {})
    for k, v in (patch or {}).items():
        if k not in DEFAULT_REMOTE_CFG:
            continue
        merged[k] = _coerce_val(DEFAULT_REMOTE_CFG[k], v)
    if "aim_key_custom_vk" in (patch or {}):
        vk = int(merged["aim_key_custom_vk"])
        merged["aim_key_custom_vk"] = vk
        merged["aim_key_custom_name"] = AIM_KEY_MAP.get(vk, f"VK_{vk}")
        merged["aim_key_mode"] = "Tùy chỉnh"
    return merged


def _check_key_validity(item, now):
    if not item:
        return False, "Key không tồn tại."
    if item.get("locked"):
        return False, "Key đã bị khóa."
    exp = item.get("expires_at")
    if exp is not None and now >= float(exp):
        return False, "Key đã hết hạn."
    return True, "OK"


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #

LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex,nofollow">
<title>Đăng nhập - QUASAR Key System</title>
<style>
:root{--bg:#0b0f14;--surface:#121821;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.box{width:100%;max-width:400px;background:var(--surface);border:1px solid var(--border);border-radius:18px;padding:32px 28px;box-shadow:0 24px 70px rgba(0,0,0,.55)}
h2{margin:0;text-align:center;font-size:20px;letter-spacing:.14em}
h2 span{color:var(--accent)}
.sub{text-align:center;color:var(--muted);font-size:13px;margin:8px 0 24px}
label{display:block;font-size:12px;color:var(--muted);margin:14px 0 6px;font-weight:600}
input{width:100%;padding:11px 12px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);font:inherit;font-size:14px;outline:none}
input:focus{border-color:var(--accent)}
.pw-wrap{position:relative}
.pw-wrap input{padding-right:64px}
.eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--muted);cursor:pointer;padding:6px 8px;font-size:12px}
button.go{width:100%;margin-top:22px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:#04120d;font:inherit;font-weight:700;cursor:pointer}
.err{margin-top:14px;padding:10px 12px;border-radius:10px;background:rgba(240,82,79,.1);border:1px solid rgba(240,82,79,.35);color:#ff8a87;font-size:13px;text-align:center}
</style>
</head>
<body>
<div class="box">
  <h2>QUASAR <span>ADMIN</span></h2>
  <div class="sub">Đăng nhập quản trị hệ thống</div>
  <form method="POST" autocomplete="on">
    <label for="u">Tài khoản</label>
    <input id="u" type="text" name="username" required autofocus>
    <label for="p">Mật khẩu</label>
    <div class="pw-wrap">
      <input id="p" type="password" name="password" required>
      <button type="button" class="eye" id="eye">Hiện</button>
    </div>
    <button class="go" type="submit">Đăng nhập</button>
  </form>
  {% if error %}<div class="err">{{ error }}</div>{% endif %}
</div>
<script>
const p=document.getElementById("p"),e=document.getElementById("eye");
e.onclick=()=>{const s=p.type==="password";p.type=s?"text":"password";e.textContent=s?"Ẩn":"Hiện";};
</script>
</body>
</html>
"""

ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex,nofollow">
<title>QUASAR Key Admin Panel</title>
<style>
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--blue:#3b82f6;--purple:#a78bfa;--danger:#f0524f;--warn:#e0a030;--ok:#3fb950;--mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px}
.wrap{max-width:1280px;margin:0 auto;padding:0 18px 64px}
section{scroll-margin-top:78px;margin-top:20px}
.topbar{position:sticky;top:0;z-index:30;background:rgba(11,15,20,.9);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.topbar .in{max-width:1280px;margin:0 auto;padding:11px 18px;display:flex;align-items:center;gap:16px}
.brand{font-weight:800;letter-spacing:.1em;white-space:nowrap}
.brand span{color:var(--accent)}
nav{display:flex;gap:4px;flex:1;flex-wrap:wrap}
nav a{color:var(--muted);text-decoration:none;padding:7px 11px;border-radius:8px;font-weight:600;font-size:13px}
nav a:hover{color:var(--text);background:var(--surface2)}
nav a.on{color:var(--accent);background:rgba(25,227,177,.12)}
.user{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px;white-space:nowrap}
.logout{color:#ff8a87;text-decoration:none;padding:6px 10px;border:1px solid rgba(240,82,79,.35);border-radius:8px;font-weight:600;font-size:12px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px}
.card h3{margin:0 0 12px;font-size:15px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.card h3 small{color:var(--muted);font-weight:500;font-size:12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-top:20px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:14px;cursor:pointer;text-align:left;color:inherit;font:inherit}
.stat .n{font-size:26px;font-weight:800;line-height:1.1}
.stat .l{color:var(--muted);font-size:12px;margin-top:4px}
.s-all .n{color:var(--accent)}.s-ok .n{color:var(--ok)}.s-exp .n{color:var(--warn)}.s-lock .n{color:var(--danger)}.s-online .n{color:var(--blue)}.s-orders .n{color:var(--purple)}
.form{display:grid;grid-template-columns:1fr 1.3fr 1.1fr 1fr 1.1fr 78px auto;gap:10px;align-items:end}
.f label{display:block;color:var(--muted);font-size:12px;margin-bottom:5px;font-weight:600}
select,input,button{font:inherit;font-size:13px}
select,input[type=text],input[type=number],input[type=search],input[type=password]{width:100%;padding:9px 10px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:9px;outline:none}
button{cursor:pointer;border:1px solid var(--border);background:var(--surface2);color:var(--text);padding:8px 12px;border-radius:9px;font-weight:600}
.btn-green{background:var(--accent);border-color:var(--accent);color:#04120d}
.btn-blue{background:var(--blue);border-color:var(--blue);color:#fff}
.btn-red{background:rgba(240,82,79,.14);border-color:rgba(240,82,79,.5);color:#ff8a87}
.btn-warn{background:rgba(224,160,48,.14);border-color:rgba(224,160,48,.5);color:#f0b84a}
.ghost{background:transparent;color:var(--muted)}
.result{display:none;margin-top:14px;border:1px solid rgba(25,227,177,.4);background:rgba(25,227,177,.06);border-radius:12px;padding:12px}
.result.show{display:block}
.rlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:10px;margin-top:10px}
.ord-item{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:10px}
.ord-pre{margin:8px 0 0;font-family:var(--mono);font-size:11.5px;color:var(--muted);white-space:pre-wrap}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.search{flex:1;min-width:220px;max-width:420px}
.seg{display:flex;background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:3px;gap:2px}
.seg button{background:none;border:0;padding:6px 11px;color:var(--muted)}
.seg button.on{background:var(--surface2);color:var(--text)}
.tw{overflow-x:auto;border:1px solid var(--border);border-radius:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:10px 11px;text-align:left;border-bottom:1px solid #1d2733;vertical-align:middle}
th{background:var(--surface2);color:var(--muted);font-size:11px;text-transform:uppercase}
code.key{font-family:var(--mono);font-weight:700;color:var(--accent)}
.oc{color:var(--purple) !important}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.b-ok{background:rgba(63,185,80,.14);color:var(--ok)}.b-lock{background:rgba(240,82,79,.14);color:#ff7a77}.b-exp{background:rgba(224,160,48,.14);color:var(--warn)}
.acts{display:flex;gap:5px;flex-wrap:wrap}
.acts select{width:auto;padding:5px 6px;font-size:12px}
.rem-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.rem-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:10px}
.rem-box{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:11px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.rem-box input[type=number],.rem-box select{width:110px}
.pw-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:60}
.toast{background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:10px 14px;border-radius:10px}
@media(max-width:980px){.form{grid-template-columns:1fr 1fr}nav{display:none}.pw-grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header class="topbar"><div class="in">
  <div class="brand">QUASAR <span>KEY</span></div>
  <nav id="nav">
    <a href="#overview" class="on">Tổng quan</a>
    <a href="#create">Tạo key</a>
    <a href="#keys">Danh sách key</a>
    <a href="#orders">Đơn hàng</a>
    <a href="#remote-panel">Remote Config</a>
    <a href="#account">Đổi mật khẩu</a>
  </nav>
  <div class="user"><span>Admin: <b>{{ admin_user }}</b></span><a class="logout" href="{{ url_for('logout') }}">Đăng xuất</a></div>
</div></header>

<div class="wrap">
  <section id="overview" style="margin-top:0">
    <div class="stats">
      <button class="stat s-all" data-f="all"><div class="n" id="st-all">0</div><div class="l">Tổng số key</div></button>
      <button class="stat s-ok" data-f="active"><div class="n" id="st-active">0</div><div class="l">Đang hoạt động</div></button>
      <button class="stat s-exp" data-f="expired"><div class="n" id="st-expired">0</div><div class="l">Hết hạn</div></button>
      <button class="stat s-lock" data-f="locked"><div class="n" id="st-locked">0</div><div class="l">Đã khóa</div></button>
      <div class="stat s-online"><div class="n" id="st-online">0</div><div class="l">Online (60s)</div></div>
      <div class="stat s-orders" id="card-orders"><div class="n" id="st-orders">0</div><div class="l">Đơn hàng</div></div>
    </div>
  </section>

  <section id="create" class="card">
    <h3>Tạo key mới</h3>
    <div class="form">
      <div class="f"><label for="dur">Thời hạn</label><select id="dur"><option value="24h">24 Giờ</option><option value="7d">7 Ngày</option><option value="30d">1 Tháng</option><option value="perm">Vĩnh viễn</option></select></div>
      <div class="f"><label for="mode">Chế độ</label><select id="mode"><option value="single_hwid">1 HWID</option><option value="multi_single_online">Đa máy (1 online)</option></select></div>
      <div class="f"><label for="buyer">Người mua</label><input id="buyer" type="text" maxlength="80"></div>
      <div class="f"><label for="ocode">Mã đơn</label><input id="ocode" type="text" maxlength="40" placeholder="Tự tạo"></div>
      <div class="f"><label for="note">Ghi chú</label><input id="note" type="text" maxlength="120"></div>
      <div class="f"><label for="count">SL</label><input id="count" type="number" min="1" max="50" value="1"></div>
      <button class="btn-green" id="btn-create">+ Tạo key</button>
    </div>
    <div class="result" id="result">
      <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <span><b id="r-n">0</b> key vừa tạo</span>
        <div style="display:flex;gap:8px">
          <button class="btn-blue" id="r-copyall">Copy keys</button>
          <button class="btn-green" id="r-copyorders">Copy đơn</button>
          <button class="ghost" id="r-close">Đóng</button>
        </div>
      </div>
      <div class="rlist" id="r-list"></div>
    </div>
  </section>

  <section id="keys" class="card">
    <h3>Danh sách key <small id="sub-count"></small></h3>
    <div class="toolbar">
      <input class="search" id="q" type="search" placeholder="Tìm key, mã đơn, người mua, HWID...">
      <div class="seg" id="seg">
        <button data-f="all" class="on">Tất cả</button>
        <button data-f="active">Hoạt động</button>
        <button data-f="expired">Hết hạn</button>
        <button data-f="locked">Đã khóa</button>
      </div>
      <button class="ghost" id="btn-refresh">↻ Tải lại</button>
      <button class="btn-blue" id="btn-csv">CSV</button>
      <button class="ghost" id="btn-json">JSON</button>
      <button class="btn-red" id="btn-purge">Xóa hết hạn</button>
    </div>
    <div class="tw">
      <table>
        <thead><tr><th>Key</th><th>Gói</th><th>Chế độ</th><th>Trạng thái</th><th>Hết hạn</th><th>HWID / Session</th><th>Đơn / Ghi chú</th><th>Thao tác</th></tr></thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </section>

  <section id="orders" class="card">
    <h3>Đơn hàng khách hàng <small id="order-count"></small></h3>
    <div class="tw">
      <table>
        <thead><tr><th>Mã đơn</th><th>Key</th><th>Người mua</th><th>Ngày mua</th><th>Gói</th><th>Thao tác</th></tr></thead>
        <tbody id="order-tbody"></tbody>
      </table>
    </div>
  </section>

  <section id="remote-panel" class="card">
    <h3>Remote Config (Đồng bộ PC) <small id="rem-meta"></small></h3>
    <div class="rem-bar">
      <select id="rem-sid" style="max-width:340px"></select>
      <button class="btn-blue" id="rem-copy-link">Copy link QR</button>
      <button class="btn-green" id="rem-save">Lưu cấu hình</button>
      <button class="btn-warn" id="rem-reset">Khôi phục mặc định</button>
    </div>
    <div class="rem-grid" id="rem-grid"></div>
  </section>

  <section id="account" class="card">
    <h3>Đổi mật khẩu admin</h3>
    <div class="pw-grid">
      <input id="pw-old" type="password" placeholder="Mật khẩu hiện tại">
      <input id="pw-new" type="password" placeholder="Mật khẩu mới (>= 8 ký tự)">
      <input id="pw-new2" type="password" placeholder="Nhập lại mật khẩu mới">
    </div>
    <div style="margin-top:12px"><button class="btn-green" id="btn-pw">Đổi mật khẩu</button></div>
  </section>
</div>
<div id="toasts"></div>

<script>
(function(){
"use strict";
const DUR_TEXT={"24h":"24 Giờ","7d":"7 Ngày","30d":"1 Tháng","perm":"Vĩnh viễn"};
const MODE_TEXT={"single_hwid":"1 HWID","multi_single_online":"Đa máy (1 online)"};
let KEYS=[], REMOTES={}, AIM_KEYS=[], filter="all", query="", extChoice={}, lastCreated=[], currentSid="";

const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtDate=ts=>ts?new Date(ts*1000).toLocaleString("vi-VN"):"Vĩnh viễn";
const statusOf=(k,now)=>k.locked?"locked":(k.expires_at!=null&&now>=k.expires_at?"expired":"active");
const isOnline=(k,now)=>!!(k.last_seen&&(now-k.last_seen<60)&&statusOf(k,now)==="active");

function toast(msg,err){
  const d=document.createElement("div");
  d.className="toast";
  if(err)d.style.borderLeftColor="var(--danger)";
  d.textContent=msg;
  $("toasts").appendChild(d);
  setTimeout(()=>d.remove(),2500);
}
function copyText(txt,label){
  if(navigator.clipboard&&window.isSecureContext){
    navigator.clipboard.writeText(txt).then(()=>toast("Đã copy "+label),()=>toast("Copy thất bại",true));
  }else{
    const ta=document.createElement("textarea");ta.value=txt;document.body.appendChild(ta);ta.select();
    try{document.execCommand("copy");toast("Đã copy "+label);}catch(e){toast("Copy thất bại",true);}
    ta.remove();
  }
}
async function api(url,body){
  const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body||{})});
  if(r.status===401){location.href="/login";return null;}
  const d=await r.json().catch(()=>null);
  if(!r.ok||!d||d.ok===false){toast((d&&d.msg)||"Lỗi thao tác",true);return null;}
  return d;
}
function orderText(k){
  return ["=== ĐƠN HÀNG SISEN ===","Mã đơn: "+(k.order_code||"-"),"Key: "+k.key,"Người mua: "+(k.buyer||"-"),"Ngày mua: "+fmtDate(k.created_at),"Gói: "+(DUR_TEXT[k.duration_type]||k.duration_type)].join("\n");
}

async function loadKeys(){
  const r=await fetch("/api/admin/keys");
  if(r.status===401){location.href="/login";return;}
  if(!r.ok)return;
  const d=await r.json();
  KEYS=Object.values(d.keys||{}).sort((a,b)=>b.created_at-a.created_at);
  render();
}
function render(){
  const now=Date.now()/1000,cnt={all:KEYS.length,active:0,expired:0,locked:0,online:0,orders:0};
  KEYS.forEach(k=>{cnt[statusOf(k,now)]++;if(isOnline(k,now))cnt.online++;if(k.order_code||k.buyer)cnt.orders++;});
  ["all","active","expired","locked"].forEach(s=>$("st-"+s).textContent=cnt[s]);
  $("st-online").textContent=cnt.online;$("st-orders").textContent=cnt.orders;
  $("sub-count").textContent=`(${KEYS.length} key · ${cnt.online} online)`;

  const q=query.trim().toLowerCase();
  const list=KEYS.filter(k=>{
    if(filter!=="all"&&statusOf(k,now)!==filter)return false;
    if(!q)return true;
    return [k.key,k.order_code,k.buyer,k.note,k.bound_hwid,k.active_hwid].join(" ").toLowerCase().includes(q);
  });

  $("tbody").innerHTML=list.length?list.map(k=>{
    const st=statusOf(k,now),kk=esc(k.key),on=isOnline(k,now);
    const badge=st==="locked"?'<span class="badge b-lock">Đã khóa</span>':st==="expired"?'<span class="badge b-exp">Hết hạn</span>':'<span class="badge b-ok">Hoạt động</span>';
    const ext=extChoice[k.key]||"24h";
    const opts=["24h","7d","30d","perm"].map(v=>`<option value="${v}"${v===ext?" selected":""}>${DUR_TEXT[v]}</option>`).join("");
    return `<tr>
      <td><code class="key">${kk}</code> <button class="ghost" data-act="copy" data-key="${kk}">Copy</button></td>
      <td>${esc(DUR_TEXT[k.duration_type]||k.duration_type)}</td>
      <td>${esc(MODE_TEXT[k.mode]||k.mode)}</td>
      <td>${badge}</td>
      <td>${esc(fmtDate(k.expires_at))}</td>
      <td style="font-family:var(--mono);font-size:11.5px">${on?"🟢":"⚪"} ${esc(k.bound_hwid||"Chưa gắn")}<br>Act: ${esc(k.active_hwid||"-")}</td>
      <td style="font-size:12px"><span class="oc">${esc(k.order_code||"-")}</span><br>${esc(k.buyer||"")}<br><span style="color:var(--muted)">${esc(k.note||"")}</span></td>
      <td><div class="acts">
        <select data-ext="${kk}">${opts}</select>
        <button class="btn-blue" data-act="extend" data-key="${kk}">Gia hạn</button>
        <button class="btn-warn" data-act="lock" data-key="${kk}">${k.locked?"Mở":"Khóa"}</button>
        <button class="btn-red" data-act="reset" data-key="${kk}">Reset</button>
        <button class="btn-red" data-act="del" data-key="${kk}">Xóa</button>
      </div></td>
    </tr>`;
  }).join(""):`<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px">Không có key phù hợp.</td></tr>`;

  const orders=KEYS.filter(k=>k.order_code||k.buyer);
  $("order-count").textContent=`(${orders.length} đơn)`;
  $("order-tbody").innerHTML=orders.length?orders.map(k=>`<tr>
    <td><code class="key oc">${esc(k.order_code||"-")}</code></td>
    <td><code class="key">${esc(k.key)}</code></td>
    <td>${esc(k.buyer||"-")}</td>
    <td>${esc(fmtDate(k.created_at))}</td>
    <td>${esc(DUR_TEXT[k.duration_type]||k.duration_type)}</td>
    <td><button class="btn-blue" data-order="${esc(k.key)}">Copy đơn</button></td>
  </tr>`).join(""):`<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px">Chưa có đơn hàng.</td></tr>`;
}

async function loadRemotes(){
  const r=await fetch("/api/admin/remotes");
  if(!r.ok)return;
  const d=await r.json();
  REMOTES=d.remotes||{}; AIM_KEYS=d.aim_keys||[];
  const sids=Object.keys(REMOTES);
  const sel=$("rem-sid");
  const prev=currentSid||sids[0]||"";
  sel.innerHTML=sids.length?sids.map(id=>`<option value="${esc(id)}"${id===prev?" selected":""}>${esc(id)} · ${esc(REMOTES[id].key||"")}</option>`).join(""):`<option value="">Chưa có phiên remote</option>`;
  currentSid=sel.value||"";
  renderRemoteEditor();
}

function renderRemoteEditor(){
  const grid=$("rem-grid");
  if(!currentSid||!REMOTES[currentSid]){
    $("rem-meta").textContent="(0 phiên)";
    grid.innerHTML='<div style="color:var(--muted)">Chưa có phiên remote nào từ client.</div>';
    return;
  }
  const rem=REMOTES[currentSid], cfg=rem.config||{};
  $("rem-meta").textContent=`Key: ${rem.key||"-"} · HWID: ${rem.hwid||"-"}`;
  const fields=[
    ["master_enable","Công tắc tổng","bool"],["aim_only_when_firing","Aim khi bắn","bool"],
    ["fast_aim_when_firing","Fast aim","bool"],["y_axis_lock_enable","Khóa trục Y","bool"],
    ["stable_y_enable","Ổn định Y","bool"],["anti_jitter_enable","Chống giật","bool"],
    ["hard_sticky_enable","Bám chặt","bool"],["osks_enable","OSKS","bool"],["noricoi_enable","Noricoi","bool"],
    ["aim_position","Vị trí aim","pos"],["aim_key_custom_vk","Phím aim","vk"],
    ["pov_radius","POV radius","num"],["pov_detect_mult","POV mult","num"],["yolo_conf","YOLO conf","num"],
    ["aim_speed","Aim speed","num"],["smooth","Smooth","num"],["deadzone","Deadzone","num"]
  ];
  grid.innerHTML=fields.map(([k,lbl,ty])=>{
    const v=cfg[k];
    let ctl="";
    if(ty==="bool")ctl=`<input type="checkbox" data-rk="${k}" ${v?"checked":""} style="width:auto;transform:scale(1.25)">`;
    else if(ty==="pos")ctl=`<select data-rk="${k}">${["Đầu","Cổ","Ngực","Bụng","Đùi"].map(o=>`<option${o===v?" selected":""}>${o}</option>`).join("")}</select>`;
    else if(ty==="vk")ctl=`<select data-rk="${k}">${AIM_KEYS.map(x=>`<option value="${x.vk}"${Number(x.vk)===Number(v)?" selected":""}>${esc(x.name)}</option>`).join("")}</select>`;
    else ctl=`<input type="number" step="any" data-rk="${k}" value="${esc(v)}">`;
    return `<div class="rem-box"><span>${lbl}</span>${ctl}</div>`;
  }).join("");
}

function collectRemotePatch(){
  const patch={};
  document.querySelectorAll("[data-rk]").forEach(el=>{
    const k=el.getAttribute("data-rk");
    if(el.type==="checkbox")patch[k]=el.checked;
    else if(el.type==="number")patch[k]=parseFloat(el.value);
    else patch[k]=el.value;
  });
  return patch;
}

$("rem-sid").onchange=e=>{currentSid=e.target.value;renderRemoteEditor();};
$("rem-copy-link").onclick=()=>{
  const rem=REMOTES[currentSid];
  if(!rem){toast("Chưa chọn phiên",true);return;}
  copyText(`${location.origin}/remote?sid=${encodeURIComponent(rem.sid)}&tok=${encodeURIComponent(rem.tok)}`,"link QR");
};
$("rem-save").onclick=async()=>{
  if(!currentSid)return;
  const d=await api("/api/admin/remote_set",{sid:currentSid,config:collectRemotePatch()});
  if(d){toast("Đã lưu cấu hình Remote");loadRemotes();}
};
$("rem-reset").onclick=async()=>{
  if(!currentSid)return;
  const d=await api("/api/admin/remote_set",{sid:currentSid,reset:true});
  if(d){toast("Đã khôi phục mặc định");loadRemotes();}
};

$("btn-create").onclick=async()=>{
  const n=Math.max(1,Math.min(50,parseInt($("count").value||"1",10)));
  const d=await api("/api/admin/create",{duration:$("dur").value,mode:$("mode").value,buyer:$("buyer").value.trim(),order_code:$("ocode").value.trim(),note:$("note").value.trim(),count:n});
  if(!d)return;
  lastCreated=d.created||[];
  $("r-n").textContent=lastCreated.length;
  $("r-list").innerHTML=lastCreated.map(k=>`<div class="ord-item"><code class="key">${esc(k.key)}</code><pre class="ord-pre">${esc(orderText(k))}</pre></div>`).join("");
  $("result").classList.add("show");
  toast("Đã tạo "+lastCreated.length+" key");
  loadKeys();
};
$("r-copyall").onclick=()=>copyText(lastCreated.map(k=>k.key).join("\n"),"tất cả key");
$("r-copyorders").onclick=()=>copyText(lastCreated.map(orderText).join("\n\n"),"tất cả đơn");
$("r-close").onclick=()=>$("result").classList.remove("show");

$("tbody").onchange=e=>{const s=e.target.closest("select[data-ext]");if(s)extChoice[s.getAttribute("data-ext")]=s.value;};
$("tbody").onclick=async e=>{
  const b=e.target.closest("button[data-act]");if(!b)return;
  const act=b.getAttribute("data-act"),key=b.getAttribute("data-key");
  if(act==="copy"){copyText(key,"key");return;}
  if(act==="del"&&!confirm("Xóa key "+key+"?"))return;
  if(act==="extend"){const sel=document.querySelector(`select[data-ext="${key}"]`);await api("/api/admin/extend",{key,duration:sel?sel.value:"24h"});toast("Đã gia hạn");}
  if(act==="lock"){await api("/api/admin/toggle_lock",{key});toast("Đã đổi trạng thái khóa");}
  if(act==="reset"){await api("/api/admin/reset_bind",{key});toast("Đã reset HWID");}
  if(act==="del"){await api("/api/admin/delete",{key});toast("Đã xóa key");}
  loadKeys();
};
$("order-tbody").onclick=e=>{
  const b=e.target.closest("button[data-order]");if(!b)return;
  const k=KEYS.find(x=>x.key===b.getAttribute("data-order"));
  if(k)copyText(orderText(k),"đơn hàng");
};
$("q").oninput=e=>{query=e.target.value;render();};
$("seg").onclick=e=>{const b=e.target.closest("button[data-f]");if(!b)return;filter=b.getAttribute("data-f");Array.from($("seg").children).forEach(x=>x.classList.toggle("on",x===b));render();};
document.querySelectorAll(".stat[data-f]").forEach(s=>s.onclick=()=>{filter=s.getAttribute("data-f");render();$("keys").scrollIntoView();});
$("card-orders").onclick=()=>$("orders").scrollIntoView();
$("btn-refresh").onclick=()=>{loadKeys();loadRemotes();toast("Đã làm mới");};
$("btn-csv").onclick=()=>location.href="/api/admin/export?format=csv";
$("btn-json").onclick=()=>location.href="/api/admin/export?format=json";
$("btn-purge").onclick=async()=>{if(!confirm("Xóa key hết hạn?"))return;const d=await api("/api/admin/purge_expired",{});if(d)toast("Đã xóa "+(d.removed||0)+" key");loadKeys();};
$("btn-pw").onclick=async()=>{
  const o=$("pw-old").value,n=$("pw-new").value,n2=$("pw-new2").value;
  if(n.length<8||n!==n2){toast("Mật khẩu mới không hợp lệ hoặc không khớp",true);return;}
  const d=await api("/api/admin/change_password",{old_password:o,new_password:n});
  if(d){$("pw-old").value=$("pw-new").value=$("pw-new2").value="";toast("Đã đổi mật khẩu");}
};

loadKeys(); loadRemotes();
setInterval(()=>{const a=document.activeElement;if(a&&(a.tagName==="INPUT"||a.tagName==="SELECT"))return;loadKeys();loadRemotes();},5000);
})();
</script>
</body>
</html>
"""

REMOTE_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<title>QUASAR REMOTE · {{ sid }}</title>
<style>
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--danger:#f0524f;--warn:#e0a030;--ok:#3fb950;--mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px;min-height:100dvh;padding-bottom:calc(84px + env(safe-area-inset-bottom))}
.topbar{position:sticky;top:0;z-index:40;background:rgba(11,15,20,.94);backdrop-filter:blur(12px);border-bottom:1px solid var(--border);padding-top:env(safe-area-inset-top)}
.topin{max-width:760px;margin:0 auto;padding:10px 14px;display:flex;align-items:center;gap:10px}
.brand{font-weight:800;letter-spacing:.1em;font-size:14px}
.brand span{color:var(--accent)}
.master-pill{display:flex;align-items:center;gap:7px;background:var(--surface2);border:1px solid var(--border);padding:4px 9px 4px 11px;border-radius:999px;margin-left:auto;font-size:12px;font-weight:700}
.meta-bar{max-width:760px;margin:0 auto;padding:0 14px 8px;display:flex;align-items:center;justify-content:space-between;font-size:11.5px;color:var(--muted)}
.syn{display:inline-flex;align-items:center;gap:6px}
.syn .dot{width:8px;height:8px;border-radius:50%;background:var(--muted)}
.syn.ok .dot{background:var(--ok);box-shadow:0 0 8px rgba(63,185,80,.8)}
.syn.bad .dot{background:var(--danger)}
.remain{color:var(--accent);font-weight:700;font-family:var(--mono)}
.qmenu{position:sticky;top:calc(68px + env(safe-area-inset-top));z-index:35;background:rgba(15,20,28,.95);border-bottom:1px solid var(--border)}
.qmenu-in{max-width:760px;margin:0 auto;padding:8px 12px;display:flex;gap:6px;overflow-x:auto;scrollbar-width:none}
.qmenu-in::-webkit-scrollbar{display:none}
.qtab{flex:0 0 auto;text-decoration:none;color:var(--muted);background:var(--surface);border:1px solid var(--border);padding:7px 12px;border-radius:999px;font-size:12px;font-weight:700;white-space:nowrap}
.qtab.on{color:#04120d;background:var(--accent);border-color:var(--accent)}
.wrap{max-width:760px;margin:0 auto;padding:12px}
section.card{scroll-margin-top:calc(120px + env(safe-area-inset-top));background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:13px;margin-bottom:12px}
.card h2{font-size:11.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:8px;font-weight:800}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 4px;border-bottom:1px solid #1a2330;min-height:48px}
.row:last-child{border-bottom:0}
.numctl{display:flex;align-items:center;gap:8px}
input[type=range]{width:110px;accent-color:var(--accent)}
input[type=number]{width:76px;min-height:38px;background:var(--bg);color:var(--accent);border:1px solid var(--border);border-radius:9px;padding:6px;text-align:center;font-family:var(--mono)}
select{min-height:38px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:6px 10px;max-width:190px}
.badge{background:rgba(25,227,177,.12);color:var(--accent);border:1px solid rgba(25,227,177,.35);padding:4px 9px;border-radius:999px;font-size:11px;font-weight:700;font-family:var(--mono)}
.key-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:10px}
.key-btn{min-height:44px;background:var(--surface2);color:var(--muted);border:1px solid var(--border);padding:8px 6px;font-size:12px;font-weight:600;border-radius:10px;cursor:pointer}
.key-btn.active{background:rgba(25,227,177,.16);color:var(--accent);border-color:var(--accent);font-weight:800}
.switch{position:relative;width:50px;height:28px;background:var(--border);border:0;border-radius:999px;cursor:pointer;transition:background .18s;flex:none}
.switch.on{background:var(--accent)}
.switch::after{content:"";position:absolute;top:3px;left:3px;width:22px;height:22px;border-radius:50%;background:#fff;transition:left .18s}
.switch.on::after{left:25px}
.footer{position:fixed;left:0;right:0;bottom:0;z-index:40;background:rgba(11,15,20,.95);border-top:1px solid var(--border);padding:9px 12px calc(9px + env(safe-area-inset-bottom))}
.footin{max-width:760px;margin:0 auto;display:flex;align-items:center;gap:8px}
.footin .hint{font-size:11px;color:var(--muted);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fbtn{min-height:40px;padding:0 13px;border-radius:10px;font-size:12.5px;font-weight:700;cursor:pointer;border:1px solid var(--border)}
#btn-sync{background:rgba(59,130,246,.16);border-color:rgba(59,130,246,.45);color:#93c5fd}
#btn-reset{background:rgba(224,160,48,.14);border-color:rgba(224,160,48,.45);color:#f0b84a}
#toast{position:fixed;left:50%;bottom:calc(76px + env(safe-area-inset-bottom));transform:translateX(-50%);background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:9px 14px;border-radius:10px;font-size:12.5px;opacity:0;transition:opacity .22s;pointer-events:none;z-index:60}
#toast.show{opacity:1}
</style>
</head>
<body>
<header class="topbar">
  <div class="topin">
    <div class="brand">QUASAR <span>REMOTE</span></div>
    <div class="master-pill"><span>Tổng</span><button class="switch" id="master-sw" aria-label="Công tắc tổng"></button></div>
  </div>
  <div class="meta-bar">
    <span class="syn" id="syn"><span class="dot"></span><span id="syn-text">Đang tải…</span></span>
    <span class="remain" id="remain">…</span>
    <span style="font-family:var(--mono)">{{ sid }}</span>
  </div>
</header>

<nav class="qmenu">
  <div class="qmenu-in" id="qmenu">
    <a class="qtab on" href="#sec-aimkey">Phím Aim</a>
    <a class="qtab" href="#sec-pos">Vị trí</a>
    <a class="qtab" href="#sec-pov">Vùng ND</a>
    <a class="qtab" href="#sec-aim">Thông số</a>
    <a class="qtab" href="#sec-toggle">Bật / Tắt</a>
  </div>
</nav>

<main class="wrap" id="c"></main>

<footer class="footer">
  <div class="footin">
    <span class="hint" id="last-sync">Chưa đồng bộ</span>
    <button class="fbtn" id="btn-sync" type="button">↻ Sync</button>
    <button class="fbtn" id="btn-reset" type="button">Mặc định</button>
  </div>
</footer>
<div id="toast"></div>

<script>
const SID={{ sid | tojson }};
const TOK={{ tok | tojson }};
const qBase='sid='+encodeURIComponent(SID)+'&tok='+encodeURIComponent(TOK);
let cfg={}, controls={}, toastTimer=null;
const sections=[
  {id:'sec-aimkey',t:'MAP PHÍM AIM',ty:'aim_key'},
  {id:'sec-pos',t:'VỊ TRÍ AIM',k:'aim_position',ty:'sel',o:['Đầu','Cổ','Ngực','Bụng','Đùi']},
  {id:'sec-pov',t:'VÙNG NHẬN DIỆN',items:[
    {k:'pov_radius',l:'Bán kính POV',min:20,max:400,st:1},{k:'pov_detect_mult',l:'Hệ số ND',min:1,max:4,st:0.05},
    {k:'pov_detect_y_scale',l:'Co giãn Y',min:0.5,max:3,st:0.05},{k:'sticky_out_pov_px',l:'Đệm ngoài POV',min:0,max:400,st:5},
    {k:'eye_crop_ratio',l:'Crop màn hình',min:0.2,max:1,st:0.01},{k:'yolo_conf',l:'Conf YOLO',min:0.01,max:0.9,st:0.01},{k:'yolo_iou',l:'IoU YOLO',min:0.1,max:0.9,st:0.05}
  ]},
  {id:'sec-aim',t:'THÔNG SỐ AIM',items:[
    {k:'aim_speed',l:'Tốc độ aim',min:0.05,max:100,st:0.5},{k:'smooth',l:'Làm mượt',min:0.01,max:2,st:0.01},
    {k:'deadzone',l:'Deadzone',min:0,max:5,st:0.05},{k:'lock_zone',l:'Lock zone',min:0.1,max:10,st:0.1},
    {k:'velocity_predict',l:'Dự đoán VT',min:0,max:3,st:0.05},{k:'y_gain_scale',l:'Hệ số Y',min:0.1,max:5,st:0.05},{k:'y_smooth_factor',l:'Y smooth',min:0.05,max:1,st:0.05}
  ]},
  {id:'sec-toggle',t:'BẬT / TẮT CHỨC NĂNG',items:[
    {k:'aim_only_when_firing',l:'Aim khi đang bắn',ty:'bool'},{k:'fast_aim_when_firing',l:'Fast aim',ty:'bool'},
    {k:'y_axis_lock_enable',l:'Khóa trục Y',ty:'bool'},{k:'stable_y_enable',l:'Ổn định Y',ty:'bool'},
    {k:'anti_jitter_enable',l:'Chống giật',ty:'bool'},{k:'hard_sticky_enable',l:'Bám chặt mục tiêu',ty:'bool'},
    {k:'osks_enable',l:'OSKS',ty:'bool'},{k:'noricoi_enable',l:'Noricoi',ty:'bool'}
  ]}
];
const c=document.getElementById('c');
function h(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e;}
function toast(msg){const t=document.getElementById('toast');t.textContent=msg;t.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.classList.remove('show'),1700);}
function setVal(k,v){fetch('/api/remote/set?'+qBase+'&key='+encodeURIComponent(k)+'&val='+encodeURIComponent(v)).then(r=>{if(r.ok)cfg[k]=v;}).catch(()=>{});}
function applyAimKeyUI(vk,name){
  cfg.aim_key_custom_vk=vk;cfg.aim_key_custom_name=name;
  const a=controls.aim;if(!a)return;
  a.sel.value=String(vk);a.badge.textContent=name+' ('+vk+')';
  Object.keys(a.btns).forEach(k=>a.btns[k].classList.toggle('active',parseInt(k,10)===parseInt(vk,10)));
}
function setAimKey(vk){
  fetch('/api/remote/set?'+qBase+'&key=aim_key_custom_vk&val='+encodeURIComponent(parseInt(vk,10)))
    .then(r=>r.ok?r.json():null).then(d=>{if(d&&d.ok&&d.config)applyAimKeyUI(d.config.aim_key_custom_vk,d.config.aim_key_custom_name);});
}
function build(){
  c.innerHTML='';Object.keys(controls).forEach(k=>delete controls[k]);
  sections.forEach(sec=>{
    const card=h('section','card');card.id=sec.id;card.appendChild(h('h2','',sec.t));
    if(sec.ty==='aim_key'){
      const row=h('div','row');row.appendChild(h('span','','Phím hiện tại'));
      const ctl=h('div','numctl');const badge=h('span','badge','');const sel=document.createElement('select');
      (cfg.aim_keys_all||[]).forEach(item=>{const o=document.createElement('option');o.value=String(item.vk);o.textContent=item.name+' ['+item.hex+']';if(parseInt(item.vk,10)===parseInt(cfg.aim_key_custom_vk||6,10))o.selected=true;sel.appendChild(o);});
      sel.onchange=()=>setAimKey(sel.value);ctl.appendChild(badge);ctl.appendChild(sel);row.appendChild(ctl);card.appendChild(row);
      const grid=h('div','key-grid');const btns={};
      (cfg.aim_keys_all||[]).forEach(item=>{const kb=h('button','key-btn'+(parseInt(item.vk,10)===parseInt(cfg.aim_key_custom_vk||6,10)?' active':''),item.name);kb.onclick=()=>setAimKey(item.vk);grid.appendChild(kb);btns[item.vk]=kb;});
      card.appendChild(grid);controls.aim={sel,badge,btns};applyAimKeyUI(parseInt(cfg.aim_key_custom_vk||6,10),cfg.aim_key_custom_name||'Chuột Phụ 2');
    }else if(sec.ty==='sel'){
      const row=h('div','row');row.appendChild(h('span','','Vị trí mục tiêu'));const s=document.createElement('select');
      sec.o.forEach(opt=>{const o=document.createElement('option');o.value=opt;o.textContent=opt;if(cfg[sec.k]===opt)o.selected=true;s.appendChild(o);});
      s.onchange=()=>{cfg[sec.k]=s.value;setVal(sec.k,s.value);};row.appendChild(s);card.appendChild(row);controls[sec.k]={kind:'sel',el:s};
    }else{
      (sec.items||[]).forEach(it=>{
        const row=h('div','row');row.appendChild(h('span','',it.l));
        if(it.ty==='bool'){
          const b=h('button','switch'+(cfg[it.k]?' on':''));b.onclick=()=>{const nv=!cfg[it.k];cfg[it.k]=nv;b.classList.toggle('on',nv);setVal(it.k,nv);};
          row.appendChild(b);controls[it.k]={kind:'bool',el:b};
        }else{
          const wrap=h('div','numctl');const range=document.createElement('input');range.type='range';range.min=it.min;range.max=it.max;range.step=it.st;range.value=cfg[it.k];
          const num=document.createElement('input');num.type='number';num.min=it.min;num.max=it.max;num.step=it.st;num.value=cfg[it.k];
          const commit=v=>{v=Math.min(it.max,Math.max(it.min,parseFloat(v)||it.min));range.value=v;num.value=v;setVal(it.k,v);};
          range.oninput=()=>num.value=range.value;range.onchange=()=>commit(range.value);num.onchange=()=>commit(num.value);
          wrap.appendChild(range);wrap.appendChild(num);row.appendChild(wrap);controls[it.k]={kind:'num',range,num};
        }
        card.appendChild(row);
      });
    }
    c.appendChild(card);
  });
  document.getElementById('master-sw').classList.toggle('on',!!cfg.master_enable);
}
function paintAll(){
  const ae=document.activeElement;
  Object.keys(controls).forEach(k=>{
    const ctl=controls[k];if(!ctl)return;
    if(ctl.kind==='bool')ctl.el.classList.toggle('on',!!cfg[k]);
    else if(ctl.kind==='num'&&ae!==ctl.range&&ae!==ctl.num){ctl.range.value=cfg[k];ctl.num.value=cfg[k];}
    else if(ctl.kind==='sel'&&ae!==ctl.el)ctl.el.value=cfg[k];
  });
  document.getElementById('master-sw').classList.toggle('on',!!cfg.master_enable);
}
function fmtRemain(sec){
  if(sec==null)return 'Vĩnh viễn';if(sec<=0)return 'Hết hạn';
  const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60);
  return d>0?`Còn ${d}d ${h}h`:(h>0?`Còn ${h}h ${m}p`:`Còn ${Math.max(1,m)}p`);
}
function setSync(ok){
  const el=document.getElementById('syn');el.classList.toggle('ok',ok);el.classList.toggle('bad',!ok);
  document.getElementById('syn-text').textContent=ok?'Đồng bộ':'Mất kết nối';
}
function poll(){
  fetch('/api/remote/get?'+qBase).then(r=>r.ok?r.json():Promise.reject()).then(d=>{
    if(!d||!d.ok||!d.config)throw 0;
    const oldVk=parseInt(cfg.aim_key_custom_vk||0,10);cfg=d.config;paintAll();
    document.getElementById('remain').textContent=fmtRemain(d.remaining_seconds);
    if(oldVk!==parseInt(cfg.aim_key_custom_vk||0,10))applyAimKeyUI(cfg.aim_key_custom_vk,cfg.aim_key_custom_name||'Chuột Phụ 2');
    setSync(true);document.getElementById('last-sync').textContent='Sync '+new Date().toLocaleTimeString('vi-VN');
  }).catch(()=>setSync(false));
}
document.getElementById('master-sw').onclick=()=>{const nv=!cfg.master_enable;cfg.master_enable=nv;paintAll();setVal('master_enable',nv);toast(nv?'Đã bật tổng':'Đã tắt tổng');};
document.getElementById('btn-sync').onclick=()=>{poll();toast('Đã đồng bộ');};
document.getElementById('btn-reset').onclick=()=>{
  if(!confirm('Khôi phục mặc định?'))return;
  fetch('/api/remote/reset?'+qBase).then(r=>r.json()).then(d=>{if(d&&d.ok){cfg=d.config;build();setSync(true);toast('Đã khôi phục');}});
};
const tabs=Array.from(document.querySelectorAll('.qtab'));
window.addEventListener('scroll',()=>{
  const y=window.scrollY+145;let cur=tabs[0];
  tabs.forEach(t=>{const s=document.querySelector(t.getAttribute('href'));if(s&&s.offsetTop<=y)cur=t;});
  tabs.forEach(t=>t.classList.toggle('on',t===cur));
},{passive:true});
fetch('/api/remote/get?'+qBase).then(r=>r.ok?r.json():Promise.reject()).then(d=>{
  if(!d||!d.ok||!d.config)throw 0;
  cfg=d.config;build();document.getElementById('remain').textContent=fmtRemain(d.remaining_seconds);
  setSync(true);setInterval(poll,1500);
}).catch(()=>{c.innerHTML='<section class="card" style="text-align:center;color:var(--warn)">Phiên không hợp lệ hoặc key hết hạn.</section>';setSync(false);});
</script>
</body>
</html>
"""

# --------------------------------------------------------------------------- #
# Routes - Auth & Admin
# --------------------------------------------------------------------------- #

def is_admin():
    return session.get("admin_logged_in") is True


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


@app.route("/healthz")
def healthz():
    return jsonify({"ok": True, "ts": time.time()})


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        ip = _client_ip()
        if not _login_rate_ok(ip):
            error = "Quá nhiều lần đăng nhập sai. Thử lại sau vài phút."
        else:
            u = request.form.get("username", "").strip()
            p = request.form.get("password", "")
            if u == ADMIN_USER and verify_admin_password(p):
                session.permanent = True
                session["admin_logged_in"] = True
                _login_clear(ip)
                return redirect(url_for("admin_panel"))
            _login_record_fail(ip)
            error = "Sai tài khoản hoặc mật khẩu."
    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@app.route("/admin")
def admin_panel():
    if not is_admin():
        return redirect(url_for("login"))
    return render_template_string(ADMIN_HTML, admin_user=ADMIN_USER)


@app.route("/api/admin/keys")
def api_admin_keys():
    if not is_admin():
        return jsonify({"ok": False}), 401
    return jsonify(load_db())


@app.route("/api/admin/remotes")
def api_admin_remotes():
    if not is_admin():
        return jsonify({"ok": False}), 401
    db = load_db()
    return jsonify({"ok": True, "remotes": db.get("remotes", {}), "aim_keys": AIM_KEYS_ALL})


@app.route("/api/admin/remote_set", methods=["POST"])
def api_admin_remote_set():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    sid = str(body.get("sid", "")).strip()
    reset = bool(body.get("reset", False))
    patch = body.get("config") if isinstance(body.get("config"), dict) else {}

    def handler(db):
        rem = db.get("remotes", {}).get(sid)
        if not rem:
            return None
        rem["config"] = DEFAULT_REMOTE_CFG.copy() if reset else _apply_remote_patch(rem.get("config"), patch)
        rem["updated_at"] = time.time()
        return rem["config"]

    cfg = _mutate_db(handler)
    if cfg is None:
        return jsonify({"ok": False, "msg": "Không tìm thấy phiên remote"}), 404
    return jsonify({"ok": True, "config": cfg})


@app.route("/api/admin/export")
def api_admin_export():
    if not is_admin():
        return jsonify({"ok": False}), 401
    fmt = request.args.get("format", "csv").lower()
    keys = list(load_db()["keys"].values())
    if fmt == "json":
        return Response(json.dumps(keys, ensure_ascii=False, indent=2),
                        mimetype="application/json; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="quasar_keys.json"'})
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow(["key", "order_code", "buyer", "duration_type", "mode", "locked", "created_at", "expires_at", "bound_hwid", "active_hwid", "last_seen", "note"])
    for k in keys:
        w.writerow([k.get("key"), k.get("order_code") or "", k.get("buyer") or "", k.get("duration_type"), k.get("mode"), int(bool(k.get("locked"))), k.get("created_at"), k.get("expires_at"), k.get("bound_hwid") or "", k.get("active_hwid") or "", k.get("last_seen"), k.get("note") or ""])
    return Response(buf.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="quasar_keys.csv"'})


@app.route("/api/admin/create", methods=["POST"])
def api_admin_create():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    dur = body.get("duration", "24h")
    if dur not in DURATION_MAP:
        dur = "24h"
    mode = body.get("mode", "single_hwid")
    if mode not in ("single_hwid", "multi_single_online"):
        mode = "single_hwid"
    buyer = str(body.get("buyer", ""))[:80]
    order_code_in = str(body.get("order_code", "")).strip()[:40]
    note = str(body.get("note", ""))[:120]
    try:
        count = max(1, min(50, int(body.get("count", 1))))
    except (TypeError, ValueError):
        count = 1
    now = time.time()
    sec = DURATION_MAP[dur]
    exp = None if sec is None else (now + sec)
    created = []

    def handler(db):
        for _ in range(count):
            code = generate_key_code()
            while code in db["keys"]:
                code = generate_key_code()
            oc = order_code_in or generate_order_code(db)
            item = {
                "key": code, "duration_type": dur, "mode": mode, "locked": False,
                "created_at": now, "expires_at": exp, "bound_hwid": None,
                "active_hwid": None, "active_session": None, "last_seen": None,
                "buyer": buyer, "order_code": oc, "note": note or buyer,
            }
            db["keys"][code] = item
            created.append(item.copy())

    _mutate_db(handler)
    return jsonify({"ok": True, "created": created})


@app.route("/api/admin/extend", methods=["POST"])
def api_admin_extend():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key, dur = str(body.get("key", "")).strip(), body.get("duration", "24h")
    if dur not in DURATION_MAP:
        return jsonify({"ok": False, "msg": "Gói không hợp lệ"}), 400

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return None
        now, sec = time.time(), DURATION_MAP[dur]
        if sec is None:
            item["duration_type"], item["expires_at"] = "perm", None
        else:
            base = item["expires_at"] if (item["expires_at"] and item["expires_at"] > now) else now
            item["expires_at"], item["duration_type"] = base + sec, dur
        return True

    if _mutate_db(handler) is None:
        return jsonify({"ok": False}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/toggle_lock", methods=["POST"])
def api_admin_toggle_lock():
    if not is_admin():
        return jsonify({"ok": False}), 401
    key = str((request.get_json(force=True, silent=True) or {}).get("key", "")).strip()
    state = {}

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return False
        item["locked"] = not bool(item.get("locked", False))
        state["locked"] = item["locked"]
        return True

    if not _mutate_db(handler):
        return jsonify({"ok": False}), 404
    return jsonify({"ok": True, "locked": state["locked"]})


@app.route("/api/admin/reset_bind", methods=["POST"])
def api_admin_reset_bind():
    if not is_admin():
        return jsonify({"ok": False}), 401
    key = str((request.get_json(force=True, silent=True) or {}).get("key", "")).strip()

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return False
        item["bound_hwid"] = item["active_hwid"] = item["active_session"] = None
        return True

    if not _mutate_db(handler):
        return jsonify({"ok": False}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/delete", methods=["POST"])
def api_admin_delete():
    if not is_admin():
        return jsonify({"ok": False}), 401
    key = str((request.get_json(force=True, silent=True) or {}).get("key", "")).strip()
    _mutate_db(lambda db: db["keys"].pop(key, None))
    return jsonify({"ok": True})


@app.route("/api/admin/purge_expired", methods=["POST"])
def api_admin_purge_expired():
    if not is_admin():
        return jsonify({"ok": False}), 401

    def handler(db):
        now, n = time.time(), 0
        for code, item in list(db["keys"].items()):
            exp = item.get("expires_at")
            if exp is not None and now >= float(exp):
                del db["keys"][code]
                n += 1
        return n

    return jsonify({"ok": True, "removed": _mutate_db(handler)})


@app.route("/api/admin/change_password", methods=["POST"])
def api_admin_change_password():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    old, new = str(body.get("old_password", "")), str(body.get("new_password", ""))
    if not verify_admin_password(old):
        return jsonify({"ok": False, "msg": "Mật khẩu hiện tại không đúng."}), 400
    if len(new) < MIN_PASS_LEN or len(new) > 128 or new == old:
        return jsonify({"ok": False, "msg": "Mật khẩu mới không hợp lệ."}), 400
    _save_admin_hash(generate_password_hash(new))
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- #
# Routes - Client Verify / Heartbeat
# --------------------------------------------------------------------------- #

@app.route("/api/verify", methods=["POST"])
def api_verify():
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip().upper()
    hwid = str(body.get("hwid", "")).strip()
    if not key or not hwid:
        return jsonify({"ok": False, "msg": "Thiếu key hoặc HWID."})
    now, info = time.time(), {}

    def handler(db):
        item = db["keys"].get(key)
        ok, msg = _check_key_validity(item, now)
        if not ok:
            info["msg"] = msg
            return None
        mode = item.get("mode", "single_hwid")
        if mode == "single_hwid":
            if item.get("bound_hwid") and item["bound_hwid"] != hwid:
                info["msg"] = "Key đã khóa cứng cho thiết bị khác."
                return None
            item["bound_hwid"] = item["active_hwid"] = hwid
        else:
            item["active_hwid"] = hwid

        new_session = str(uuid.uuid4())
        item["active_session"] = new_session
        item["last_seen"] = now

        sid = str(body.get("remote_sid", "")).strip() or uuid.uuid4().hex[:10]
        tok = str(body.get("remote_tok", "")).strip() or secrets.token_urlsafe(12)
        incoming_cfg = body.get("config") if isinstance(body.get("config"), dict) else {}

        rem = db["remotes"].get(sid)
        if not rem:
            db["remotes"][sid] = {
                "sid": sid, "tok": tok, "key": key, "hwid": hwid,
                "updated_at": now, "config": _apply_remote_patch(DEFAULT_REMOTE_CFG, incoming_cfg),
            }
        else:
            rem.update({"tok": tok, "key": key, "hwid": hwid, "updated_at": now})
            if incoming_cfg:
                rem["config"] = _apply_remote_patch(rem.get("config"), incoming_cfg)

        info.update({"item": item, "sid": sid, "tok": tok, "mode": mode, "session": new_session, "cfg": db["remotes"][sid]["config"]})
        return True

    if _mutate_db(handler) is None:
        return jsonify({"ok": False, "msg": info.get("msg", "Xác thực thất bại.")})
    exp = info["item"].get("expires_at")
    return jsonify({
        "ok": True, "msg": "Xác thực thành công.", "session_token": info["session"],
        "expires_at": exp, "remaining_seconds": None if exp is None else max(0.0, float(exp) - now),
        "mode": info["mode"], "remote_sid": info["sid"], "remote_tok": info["tok"], "config": info["cfg"],
    })


@app.route("/api/heartbeat", methods=["POST"])
def api_heartbeat():
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip().upper()
    hwid = str(body.get("hwid", "")).strip()
    sess = str(body.get("session_token", "")).strip()
    now, out = time.time(), {}

    def handler(db):
        item = db["keys"].get(key)
        ok, msg = _check_key_validity(item, now)
        if not ok:
            out["msg"] = msg
            return None
        mode = item.get("mode", "single_hwid")
        if mode == "single_hwid" and item.get("bound_hwid") and item["bound_hwid"] != hwid:
            out["msg"] = "Sai thiết bị HWID."
            return None
        if mode != "single_hwid" and item.get("active_session") and item["active_session"] != sess:
            out["msg"], out["kicked"] = "Tài khoản đã đăng nhập trên thiết bị khác.", True
            return None
        item["last_seen"] = now
        sid = str(body.get("remote_sid", "")).strip()
        incoming_cfg = body.get("config") if isinstance(body.get("config"), dict) else {}
        rem_cfg = None
        if sid and sid in db["remotes"]:
            rem = db["remotes"][sid]
            if incoming_cfg:
                rem["config"] = _apply_remote_patch(rem.get("config"), incoming_cfg)
                rem["updated_at"] = now
            rem_cfg = rem["config"]
        out.update({"config": rem_cfg, "expires_at": item.get("expires_at")})
        return True

    if _mutate_db(handler) is None:
        return jsonify({"ok": False, "msg": out.get("msg", "Heartbeat thất bại."), "kicked": out.get("kicked", False)})
    exp = out.get("expires_at")
    return jsonify({"ok": True, "expires_at": exp, "remaining_seconds": None if exp is None else max(0.0, float(exp) - now), "config": out.get("config")})


# --------------------------------------------------------------------------- #
# Routes - Remote Config Page & API
# --------------------------------------------------------------------------- #

def _auth_remote(db):
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return None, None
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    return (rem, key_item) if ok else (None, None)


@app.route("/remote")
def remote_page():
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    db = load_db()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return "<h3 style='font-family:sans-serif;color:#f0524f;padding:20px'>QR không hợp lệ.</h3>", 403
    ok, _ = _check_key_validity(db["keys"].get(rem.get("key", "")), time.time())
    if not ok:
        return "<h3 style='font-family:sans-serif;color:#e0a030;padding:20px'>Key đã hết hạn hoặc bị khóa.</h3>", 403
    return render_template_string(REMOTE_HTML, sid=sid, tok=tok)


@app.route("/api/remote/get")
def api_remote_get():
    db = load_db()
    rem, key_item = _auth_remote(db)
    if not rem:
        return jsonify({"ok": False}), 403
    cfg = _apply_remote_patch(rem.get("config"), {})
    cfg["aim_keys_all"] = AIM_KEYS_ALL
    exp = key_item.get("expires_at")
    return jsonify({"ok": True, "config": cfg, "remaining_seconds": None if exp is None else max(0.0, float(exp) - time.time())})


@app.route("/api/remote/set")
def api_remote_set():
    key_param = request.args.get("key", "").strip()
    val_str = request.args.get("val", "")

    def handler(db):
        rem, _ = _auth_remote(db)
        if not rem:
            return None
        rem["config"] = _apply_remote_patch(rem.get("config"), {key_param: val_str})
        rem["updated_at"] = time.time()
        return rem["config"]

    cfg = _mutate_db(handler)
    if cfg is None:
        return jsonify({"ok": False}), 403
    return jsonify({"ok": True, "config": cfg})


@app.route("/api/remote/reset")
def api_remote_reset():
    def handler(db):
        rem, _ = _auth_remote(db)
        if not rem:
            return None
        rem["config"] = DEFAULT_REMOTE_CFG.copy()
        rem["updated_at"] = time.time()
        return rem["config"]

    cfg = _mutate_db(handler)
    if cfg is None:
        return jsonify({"ok": False}), 403
    return jsonify({"ok": True, "config": cfg})


if __name__ == "__main__":
    if not os.environ.get("ADMIN_PASS"):
        logger.warning("⚠ Đang dùng mật khẩu admin mặc định — hãy đặt ADMIN_PASS khi deploy.")
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    logger.info("QUASAR Key Server chạy tại http://%s:%s", host, port)
    app.run(host=host, port=port, debug=False)