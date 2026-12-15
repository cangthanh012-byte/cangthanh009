# -*- coding: utf-8 -*-
"""
QUASAR Key Server - bản nâng cấp
--------------------------------
- Quản lý key: tạo, gia hạn, khóa/mở khóa, reset HWID, xóa, xuất CSV/JSON, dọn key hết hạn
- Sinh đơn hàng khách hàng (mã đơn, người mua, ngày mua) và copy nhanh
- Xác thực HWID + heartbeat cho client (single HWID / đa thiết bị 1 online)
- Trang Remote config cho thiết bị phụ (aim settings)
- Prefix key mặc định: SISEN-XXXX-XXXX

Chạy:
    pip install -r requirements.txt
    python key_server_3.py

Biến môi trường:
    SECRET_KEY      Khóa bí mật phiên đăng nhập (tự lưu file secret_key.txt nếu để trống)
    DATABASE_URL    Chuỗi PostgreSQL (để trống = lưu file keys_db.json)
    ADMIN_USER      Tài khoản admin (mặc định: cang2008)
    ADMIN_PASS      Mật khẩu admin lần đầu (nên đặt; sau khi đổi sẽ lưu hash)
    HOST / PORT     Máy cổng lắng nghe (mặc định 0.0.0.0:5000)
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
    """Lấy SECRET_KEY từ env; nếu trống thì tạo và lưu đĩa để không reset session khi restart."""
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
DB_LOCK = threading.Lock()       # khóa I/O storage dưới (PG conn / file)
STATE_LOCK = threading.RLock()  # khóa đọc-sửa-ghi toàn bộ state, tránh mất dữ liệu khi đồng thời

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
# Rate limit đăng nhập (chống brute force, in-memory đơn giản)
# --------------------------------------------------------------------------- #

LOGIN_FAILS = {}
LOGIN_MAX_FAIL = 6
LOGIN_WINDOW = 300  # giây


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
# Storage: PostgreSQL (nếu có DATABASE_URL) hoặc file JSON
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
                if not row:
                    return default_val
                return row["v"]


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
            logger.warning("Đọc PostgreSQL thất bại, dùng dữ liệu rỗng: %s", e)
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
    """Đọc -> sửa -> ghi trong cùng một khóa để không mất thay đổi khi nhiều request chạy song song."""
    with STATE_LOCK:
        db = load_db()
        result = handler(db)
        save_db(db)
        return result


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
    """Mã đơn tự động: DH-XXXXXX, đảm bảo không trùng trong dữ liệu hiện tại."""
    while True:
        oc = "DH-" + secrets.token_hex(3).upper()
        if not any(k.get("order_code") == oc for k in db["keys"].values()):
            return oc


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
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2319e3b1'/%3E%3Cpath d='M10 16l4 4 8-9' stroke='%230b0f14' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--danger:#f0524f}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;color:var(--text);
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;position:relative;overflow:hidden;
background:var(--bg)}
body::before,body::after{content:"";position:absolute;border-radius:50%;filter:blur(90px);opacity:.16;pointer-events:none}
body::before{width:420px;height:420px;background:var(--accent);top:-160px;left:-120px}
body::after{width:380px;height:380px;background:#3b82f6;bottom:-160px;right:-100px;opacity:.10}
.box{position:relative;width:100%;max-width:400px;background:linear-gradient(180deg,rgba(255,255,255,.03),transparent 40%),var(--surface);
border:1px solid var(--border);border-radius:18px;padding:34px 30px;box-shadow:0 24px 70px rgba(0,0,0,.55)}
.logo{width:54px;height:54px;border-radius:14px;background:linear-gradient(135deg,var(--accent),#0fb98f);display:grid;place-items:center;margin:0 auto 16px;box-shadow:0 8px 24px rgba(25,227,177,.25)}
h2{margin:0;text-align:center;font-size:20px;letter-spacing:.14em;font-weight:800}
h2 span{color:var(--accent)}
.sub{text-align:center;color:var(--muted);font-size:13px;margin:8px 0 26px}
label{display:block;font-size:12px;color:var(--muted);margin:14px 0 6px;font-weight:600}
.field{position:relative}
.field svg{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--muted);pointer-events:none}
input{width:100%;padding:11px 12px 11px 36px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);font:inherit;font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(25,227,177,.15)}
input.pw{padding-right:64px}
.eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--muted);cursor:pointer;padding:6px 8px;font-size:12px;font-family:inherit}
.eye:hover{color:var(--text)}
button.go{width:100%;margin-top:24px;padding:12px;border:0;border-radius:10px;background:linear-gradient(135deg,var(--accent),#0fb98f);color:#04120d;font:inherit;font-weight:700;font-size:14px;cursor:pointer;transition:filter .15s,transform .05s;box-shadow:0 10px 26px rgba(25,227,177,.22)}
button.go:hover{filter:brightness(1.08)}
button.go:active{transform:translateY(1px)}
.err{margin-top:16px;padding:10px 12px;border-radius:10px;background:rgba(240,82,79,.1);border:1px solid rgba(240,82,79,.35);color:#ff8a87;font-size:13px;text-align:center;animation:shake .3s ease}
@keyframes shake{0%,100%{transform:translateX(0)}25%{transform:translateX(-5px)}75%{transform:translateX(5px)}}
.foot{margin-top:18px;text-align:center;color:var(--muted);font-size:11px}
</style>
</head>
<body>
<div class="box">
  <div class="logo"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#04120d" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/></svg></div>
  <h2>QUASAR <span>ADMIN</span></h2>
  <div class="sub">Đăng nhập để quản lý key hệ thống</div>
  <form method="POST" autocomplete="on">
    <label for="u">Tài khoản</label>
    <div class="field">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6 8-6s8 2 8 6"/></svg>
      <input id="u" type="text" name="username" placeholder="Nhập tài khoản" autocomplete="username" required autofocus>
    </div>
    <label for="p">Mật khẩu</label>
    <div class="field">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
      <input id="p" class="pw" type="password" name="password" placeholder="Nhập mật khẩu" autocomplete="current-password" required>
      <button type="button" class="eye" id="eye">Hiện</button>
    </div>
    <button class="go" type="submit">Đăng nhập</button>
  </form>
  {% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
  <div class="foot">QUASAR Key System · Khu vực quản trị</div>
</div>
<script>
var p=document.getElementById("p"),e=document.getElementById("eye");
e.addEventListener("click",function(){var s=p.type==="password";p.type=s?"text":"password";e.textContent=s?"Ẩn":"Hiện";});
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
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2319e3b1'/%3E%3Cpath d='M10 16l4 4 8-9' stroke='%230b0f14' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--blue:#3b82f6;--purple:#a78bfa;--danger:#f0524f;--warn:#e0a030;--ok:#3fb950;--mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.45}
body::before{content:"";position:fixed;inset:0;background:radial-gradient(900px 420px at 80% -10%,rgba(25,227,177,.08),transparent 60%),radial-gradient(700px 380px at -10% 20%,rgba(59,130,246,.06),transparent 60%);pointer-events:none}
.wrap{max-width:1240px;margin:0 auto;padding:0 20px 60px;position:relative}
section{scroll-margin-top:84px;margin-top:22px}
/* top bar */
.topbar{position:sticky;top:0;z-index:30;background:rgba(11,15,20,.88);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.topbar .in{max-width:1240px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:20px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;letter-spacing:.1em;white-space:nowrap}
.brand i{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,var(--accent),#0fb98f);display:grid;place-items:center;box-shadow:0 6px 18px rgba(25,227,177,.25)}
.brand span{color:var(--accent)}
nav{display:flex;gap:4px;flex:1;flex-wrap:wrap}
nav a{color:var(--muted);text-decoration:none;padding:7px 12px;border-radius:8px;font-weight:600;font-size:13px;transition:.15s}
nav a:hover{color:var(--text);background:var(--surface2)}
nav a.on{color:var(--accent);background:rgba(25,227,177,.1)}
.user{display:flex;align-items:center;gap:12px;color:var(--muted);font-size:13px;white-space:nowrap}
.user b{color:var(--text)}
.logout{color:#ff8a87;text-decoration:none;padding:6px 10px;border:1px solid rgba(240,82,79,.35);border-radius:8px;font-weight:600;font-size:12px}
.logout:hover{background:rgba(240,82,79,.12)}
/* cards */
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px}
.card h3{margin:0 0 14px;font-size:15px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.card h3 small{color:var(--muted);font-weight:500;font-size:12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:22px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:14px 16px;cursor:pointer;transition:.15s;text-align:left;color:inherit;font:inherit;position:relative;overflow:hidden}
.stat:hover{border-color:#34445c;transform:translateY(-1px)}
.stat .n{font-size:28px;font-weight:800;line-height:1.1}
.stat .l{color:var(--muted);font-size:12px;margin-top:4px}
.stat .ico{position:absolute;right:12px;top:12px;opacity:.5}
.stat.s-ok .n{color:var(--ok)}.stat.s-exp .n{color:var(--warn)}.stat.s-lock .n{color:var(--danger)}.stat.s-all .n{color:var(--accent)}.stat.s-online .n{color:var(--blue)}.stat.s-orders .n{color:var(--purple)}
/* form */
.form{display:grid;grid-template-columns:1fr 1.3fr 1.2fr 1fr 1fr 84px auto;gap:12px;align-items:end}
.f label{display:block;color:var(--muted);font-size:12px;margin-bottom:6px;font-weight:600}
select,input,button{font:inherit;font-size:13px}
select,input[type=text],input[type=number],input[type=search],input[type=password]{width:100%;padding:9px 11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:9px;outline:none;transition:border-color .15s,box-shadow .15s}
select:focus,input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(25,227,177,.14)}
button{cursor:pointer;border:1px solid var(--border);background:var(--surface2);color:var(--text);padding:8px 13px;border-radius:9px;font-weight:600;transition:filter .15s,background .15s}
button:hover{filter:brightness(1.15)}
button:disabled{opacity:.5;cursor:wait}
.btn-green{background:var(--accent);border-color:var(--accent);color:#04120d;padding:9px 18px}
.btn-blue{background:var(--blue);border-color:var(--blue);color:#fff}
.btn-red{background:rgba(240,82,79,.14);border-color:rgba(240,82,79,.5);color:#ff8a87}
.btn-warn{background:rgba(224,160,48,.14);border-color:rgba(224,160,48,.5);color:#f0b84a}
.ghost{background:transparent;color:var(--muted)}
/* result / order preview */
.result{display:none;margin-top:16px;border:1px solid rgba(25,227,177,.4);background:rgba(25,227,177,.06);border-radius:12px;padding:14px}
.result.show{display:block;animation:pop .25s ease}
.result .hd{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.result .hd b{color:var(--accent)}
.result .btns{display:flex;gap:8px;flex-wrap:wrap}
.rlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:10px;max-height:360px;overflow:auto}
.ord-item{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:10px 12px}
.ord-top{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.ord-btns{display:flex;gap:6px;flex-wrap:wrap}
.ord-btns button{padding:5px 10px;font-size:12px}
.ord-pre{margin:0;background:#0d141c;border:1px solid var(--border);border-radius:8px;padding:9px 11px;font-family:var(--mono);font-size:11.5px;color:var(--muted);white-space:pre-wrap;word-break:break-all;line-height:1.65}
.oc{color:var(--purple) !important}
@keyframes pop{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
/* toolbar + search */
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.search{position:relative;flex:1;min-width:240px;max-width:460px}
.search svg{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--muted);pointer-events:none}
.search input{padding-left:36px;padding-right:32px}
.search .x{position:absolute;right:5px;top:50%;transform:translateY(-50%);padding:3px 8px;background:none;border:0;color:var(--muted);display:none}
.search.has .x{display:block}
.sugg{display:none;position:absolute;left:0;right:0;top:calc(100% + 6px);background:var(--surface2);border:1px solid var(--border);border-radius:12px;box-shadow:0 14px 40px rgba(0,0,0,.5);z-index:20;overflow:hidden}
.sugg.show{display:block}
.sugg .gh{display:flex;justify-content:space-between;padding:8px 12px 4px;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.sugg .gh a{color:var(--accent);cursor:pointer;text-transform:none;letter-spacing:0}
.si{display:flex;align-items:center;gap:10px;padding:8px 12px;cursor:pointer}
.si.act,.si:hover{background:rgba(25,227,177,.09)}
.si .t{font-size:10px;font-weight:700;color:var(--muted);border:1px solid var(--border);border-radius:5px;padding:1px 6px;min-width:52px;text-align:center}
.si .tx{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.si .tx.m{font-family:var(--mono);font-size:12px}
mark{background:rgba(25,227,177,.25);color:var(--accent);border-radius:3px;padding:0 1px}
.seg{display:flex;background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:3px;gap:2px}
.seg button{background:none;border:0;padding:6px 12px;color:var(--muted);border-radius:7px}
.seg button.on{background:var(--surface2);color:var(--text);box-shadow:0 0 0 1px var(--border)}
.count{margin-left:auto;color:var(--muted);font-size:12px}
/* table */
.tw{overflow-x:auto;border:1px solid var(--border);border-radius:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:11px 12px;text-align:left;border-bottom:1px solid #1d2733;vertical-align:middle}
th{background:var(--surface2);color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em;white-space:nowrap}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:rgba(255,255,255,.02)}
tr.fresh{animation:flash 2.4s ease}
@keyframes flash{0%,40%{background:rgba(25,227,177,.16)}100%{background:transparent}}
.keycell{display:flex;align-items:center;gap:6px}
code.key{font-family:var(--mono);font-weight:700;font-size:13px;color:var(--accent);white-space:nowrap}
.icon-btn{padding:4px 7px;display:inline-flex;align-items:center;background:transparent;color:var(--muted)}
.icon-btn:hover{color:var(--accent)}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
.b-ok{background:rgba(63,185,80,.14);color:var(--ok)}
.b-lock{background:rgba(240,82,79,.14);color:#ff7a77}
.b-exp{background:rgba(224,160,48,.14);color:var(--warn)}
.sub{color:var(--muted);font-size:11px}
.hw{font-size:11px;color:var(--muted);line-height:1.7;font-family:var(--mono)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--muted);display:inline-block;margin-right:5px;vertical-align:middle}
.dot.on{background:var(--ok);box-shadow:0 0 7px rgba(63,185,80,.8);animation:pulse 1.6s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}
.acts{display:flex;gap:5px;flex-wrap:wrap;align-items:center}
.acts select{width:auto;padding:5px 6px;font-size:12px}
.acts button{padding:5px 9px;font-size:12px}
.empty{text-align:center;color:var(--muted);padding:34px 10px}
/* toast */
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:60}
.toast{background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:10px 14px;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.5);animation:pop .2s ease}
.toast.err{border-left-color:var(--danger)}
/* đổi mật khẩu */
.pw-head{display:flex;align-items:center;gap:10px;margin-bottom:14px}
.pw-head .pic{width:38px;height:38px;border-radius:11px;background:rgba(167,139,250,.14);border:1px solid rgba(167,139,250,.3);display:grid;place-items:center;color:var(--purple)}
.pw-head .t{font-size:15px;font-weight:700}
.pw-head .t small{display:block;color:var(--muted);font-weight:500;font-size:12px;margin-top:2px}
.pw-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}
.pw-field label{display:block;color:var(--muted);font-size:12px;margin-bottom:6px;font-weight:600}
.pwfield{position:relative}
.pwfield input{padding-right:38px}
.pw-eye{position:absolute;right:5px;top:50%;transform:translateY(-50%);background:transparent;border:0;color:var(--muted);padding:6px;cursor:pointer;display:inline-flex}
.pw-eye:hover,.pw-eye.on{color:var(--accent)}
.strength{display:flex;align-items:center;gap:8px;margin-top:7px}
.strength .bar{flex:1;height:5px;background:var(--bg);border:1px solid var(--border);border-radius:99px;overflow:hidden}
.strength .bar i{display:block;height:100%;width:0;border-radius:99px;transition:width .25s,background .25s}
.strength .bar i.b1{background:var(--danger)}.strength .bar i.b2{background:var(--warn)}.strength .bar i.b3{background:#e0c34a}.strength .bar i.b4{background:var(--ok)}
#pw-strength-text{font-size:11px;color:var(--muted);min-width:44px;text-align:right}
.match{font-size:12px;margin-top:6px;min-height:15px}
.match.ok{color:var(--ok)}.match.bad{color:var(--danger)}
.pw-rules{list-style:none;margin:12px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:6px 18px}
.pw-rules li{font-size:12px;color:var(--muted);padding-left:18px;position:relative}
.pw-rules li::before{content:"○";position:absolute;left:0;color:var(--muted)}
.pw-rules li.ok{color:var(--ok)}
.pw-rules li.ok::before{content:"✓";color:var(--ok)}
.pw-actions{margin-top:16px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.pw-actions button{padding:11px 20px;display:inline-flex;align-items:center;gap:8px}
@media(max-width:980px){.form{grid-template-columns:1fr 1fr}.form .f.wide{grid-column:1/-1}nav{display:none}.user span{display:none}.pw-grid{grid-template-columns:1fr 1fr}}
@media(max-width:760px){
 .wrap{padding:0 12px 50px}.topbar .in{padding:10px 12px}
 .form{grid-template-columns:1fr}
 .pw-grid{grid-template-columns:1fr}
 .count{margin-left:0;width:100%}
 .tw{border:0}table,tbody,tr,td{display:block}thead{display:none}
 tr{background:var(--surface2);border:1px solid var(--border);border-radius:12px;margin-bottom:10px;padding:6px 4px}
 td{display:flex;justify-content:space-between;gap:12px;border:0;padding:7px 10px}
 td::before{content:attr(data-label);color:var(--muted);font-size:11px;text-transform:uppercase;flex:0 0 84px}
 td>*{text-align:right}.acts{justify-content:flex-end}
}
</style>
</head>
<body>
<header class="topbar"><div class="in">
  <div class="brand"><i><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#04120d" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/></svg></i>QUASAR&nbsp;<span>KEY</span></div>
  <nav id="nav">
    <a href="#overview" class="on">Tổng quan</a>
    <a href="#create">Tạo key</a>
    <a href="#keys">Danh sách key</a>
    <a href="#orders">Đơn hàng</a>
    <a href="#account">Đổi mật khẩu</a>
  </nav>
  <div class="user"><span>Admin: <b>{{ admin_user }}</b></span><a class="logout" href="{{ url_for('logout') }}">Đăng xuất</a></div>
</div></header>

<div class="wrap">
  <section id="overview" style="margin-top:0">
    <div class="stats">
      <button class="stat s-all" data-f="all"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg><div class="n" id="st-all">0</div><div class="l">Tổng số key</div></button>
      <button class="stat s-ok" data-f="active"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6L9 17l-5-5"/></svg><div class="n" id="st-active">0</div><div class="l">Đang hoạt động</div></button>
      <button class="stat s-exp" data-f="expired"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg><div class="n" id="st-expired">0</div><div class="l">Hết hạn</div></button>
      <button class="stat s-lock" data-f="locked"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg><div class="n" id="st-locked">0</div><div class="l">Đã khóa</div></button>
      <div class="stat s-online"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/></svg><div class="n" id="st-online">0</div><div class="l">Đang online (60s)</div></div>
      <div class="stat s-orders" id="card-orders"><svg class="ico" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 2h12v20l-3.5-2-2.5 2-2.5-2L6 22z"/><path d="M9 8h6M9 12h6"/></svg><div class="n" id="st-orders">0</div><div class="l">Đơn hàng</div></div>
    </div>
  </section>

  <section id="create" class="card">
    <h3>Tạo key mới <small>Nhập người mua / mã đơn để sinh đơn hàng copy nhanh</small></h3>
    <div class="form">
      <div class="f"><label for="dur">Thời hạn</label>
        <select id="dur">
          <option value="24h">24 Giờ</option>
          <option value="7d">7 Ngày</option>
          <option value="30d">1 Tháng</option>
          <option value="perm">Vĩnh viễn</option>
        </select></div>
      <div class="f"><label for="mode">Chế độ</label>
        <select id="mode">
          <option value="single_hwid">Khóa cứng 1 HWID (1 thiết bị)</option>
          <option value="multi_single_online">Đa thiết bị (1 online - kick máy cũ)</option>
        </select></div>
      <div class="f"><label for="buyer">Người mua</label>
        <input id="buyer" type="text" maxlength="80" placeholder="Tên khách hàng"></div>
      <div class="f"><label for="ocode">Mã đơn</label>
        <input id="ocode" type="text" maxlength="40" placeholder="Tự tạo nếu để trống"></div>
      <div class="f"><label for="note">Ghi chú</label>
        <input id="note" type="text" maxlength="120" placeholder="Ghi thêm (mã đơn cũ...)"></div>
      <div class="f"><label for="count">SL</label>
        <input id="count" type="number" min="1" max="50" value="1"></div>
      <button class="btn-green" id="btn-create">+ Tạo key</button>
    </div>
    <div class="result" id="result">
      <div class="hd"><span><b id="r-n">0</b> key / đơn hàng vừa tạo</span>
        <div class="btns">
          <button class="btn-blue" id="r-copyall">Sao chép tất cả key</button>
          <button class="btn-green" id="r-copyorders">Sao chép tất cả đơn</button>
          <button class="ghost" id="r-close">Đóng</button>
        </div></div>
      <div class="rlist" id="r-list"></div>
    </div>
  </section>

  <section id="keys" class="card">
    <h3>Danh sách key <small id="sub-count"></small></h3>
    <div class="toolbar">
      <div class="search" id="search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <input id="q" type="search" placeholder="Tìm theo key, mã đơn, người mua, HWID..." autocomplete="off" spellcheck="false">
        <button class="x" id="q-clear" title="Xóa tìm kiếm" type="button">✕</button>
        <div class="sugg" id="sugg"></div>
      </div>
      <div class="seg" id="seg">
        <button data-f="all" class="on">Tất cả</button>
        <button data-f="active">Hoạt động</button>
        <button data-f="expired">Hết hạn</button>
        <button data-f="locked">Đã khóa</button>
      </div>
      <button class="ghost" id="btn-refresh" title="Tải lại dữ liệu">↻ Tải lại</button>
      <button class="btn-blue" id="btn-csv">Xuất CSV</button>
      <button class="ghost" id="btn-json">Xuất JSON</button>
      <button class="btn-red" id="btn-purge">Xóa key hết hạn</button>
      <span class="count" id="count-info"></span>
    </div>
    <div class="tw">
      <table>
        <thead><tr>
          <th>Key</th><th>Gói</th><th>Chế độ</th><th>Trạng thái</th><th>Hết hạn</th><th>HWID / Session</th><th>Đơn / Ghi chú</th><th>Thao tác</th>
        </tr></thead>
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

  <section id="account" class="card">
    <div class="pw-head">
      <div class="pic"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.6"/></svg></div>
      <div class="t">Đổi mật khẩu admin<small>Tài khoản: {{ admin_user }} · Mật khẩu mới tối thiểu 8 ký tự</small></div>
    </div>
    <div class="pw-grid">
      <div class="pw-field">
        <label for="pw-old">Mật khẩu hiện tại</label>
        <div class="pwfield">
          <input id="pw-old" type="password" autocomplete="current-password">
          <button type="button" class="pw-eye" data-for="pw-old" title="Hiện/ẩn">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
      </div>
      <div class="pw-field">
        <label for="pw-new">Mật khẩu mới</label>
        <div class="pwfield">
          <input id="pw-new" type="password" autocomplete="new-password" placeholder="Tối thiểu 8 ký tự">
          <button type="button" class="pw-eye" data-for="pw-new" title="Hiện/ẩn">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <div class="strength"><div class="bar"><i id="pw-bar"></i></div><span id="pw-strength-text"></span></div>
      </div>
      <div class="pw-field">
        <label for="pw-new2">Nhập lại mật khẩu mới</label>
        <div class="pwfield">
          <input id="pw-new2" type="password" autocomplete="new-password">
          <button type="button" class="pw-eye" data-for="pw-new2" title="Hiện/ẩn">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <div class="match" id="pw-match"></div>
      </div>
    </div>
    <ul class="pw-rules">
      <li data-r="len">Tối thiểu 8 ký tự</li>
      <li data-r="up">Có chữ hoa (A-Z)</li>
      <li data-r="num">Có chữ số (0-9)</li>
      <li data-r="sym">Có ký tự đặc biệt (!@#...)</li>
    </ul>
    <div class="pw-actions">
      <button class="btn-green" id="btn-pw">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M20 6L9 17l-5-5"/></svg>
        Đổi mật khẩu
      </button>
    </div>
  </section>
</div>
<div id="toasts"></div>

<script>
(function(){
"use strict";
var DUR_TEXT={"24h":"24 Giờ","7d":"7 Ngày","30d":"1 Tháng","perm":"Vĩnh viễn"};
var MODE_TEXT={"single_hwid":"1 HWID","multi_single_online":"Đa máy (1 online)"};
var COPY_SVG='<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/></svg>';
var RECENT_KEY="quasar_recent_search";
var KEYS=[],filter="all",query="",fresh={},extChoice={},suggItems=[],suggIdx=-1,lastCreated=[];

function $(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function foldMap(s){
  var f="",map=[];s=String(s==null?"":s);
  for(var i=0;i<s.length;i++){
    var c=s[i].normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/đ/g,"d");
    for(var j=0;j<c.length;j++){f+=c[j];map.push(i);}
  }
  return {f:f,map:map};
}
function fold(s){return foldMap(s).f;}
function highlight(text,q){
  var qf=fold(q.trim());if(!qf)return esc(text);
  var m=foldMap(text),i=m.f.indexOf(qf);
  if(i<0)return esc(text);
  var a=m.map[i],b=m.map[i+qf.length-1]+1;
  return esc(text.slice(0,a))+"<mark>"+esc(text.slice(a,b))+"</mark>"+esc(text.slice(b));
}
function fmtDate(ts){return ts?new Date(ts*1000).toLocaleString("vi-VN"):"Vĩnh viễn";}
function remainText(exp,now){
  if(!exp)return "Không giới hạn";
  var d=exp-now;if(d<=0)return "Đã hết hạn";
  var days=Math.floor(d/86400),h=Math.floor(d%86400/3600),m=Math.floor(d%3600/60);
  if(days>0)return "Còn "+days+" ngày "+h+" giờ";
  if(h>0)return "Còn "+h+" giờ "+m+" phút";
  return "Còn "+Math.max(1,m)+" phút";
}
function ago(ts){
  if(!ts)return "-";
  var s=Date.now()/1000-ts;
  if(s<10)return "vừa xong";
  if(s<60)return Math.floor(s)+" giây trước";
  if(s<3600)return Math.floor(s/60)+" phút trước";
  if(s<86400)return Math.floor(s/3600)+" giờ trước";
  return Math.floor(s/86400)+" ngày trước";
}
function statusOf(k,now){
  if(k.locked)return "locked";
  if(k.expires_at!==null&&k.expires_at!==undefined&&now>=k.expires_at)return "expired";
  return "active";
}
function isOnline(k,now){
  return !!(k.last_seen&&(now-k.last_seen<60)&&statusOf(k,now)==="active");
}
function orderText(k){
  var lines=[
    "=== ĐƠN HÀNG SISEN ===",
    "Mã đơn: "+(k.order_code||"-"),
    "Key: "+k.key,
    "Người mua: "+(k.buyer||"-"),
    "Ngày mua: "+fmtDate(k.created_at),
    "Gói: "+(DUR_TEXT[k.duration_type]||k.duration_type),
    "Chế độ: "+(MODE_TEXT[k.mode]||k.mode)
  ];
  if(k.expires_at)lines.push("Hết hạn: "+fmtDate(k.expires_at));
  if(k.note)lines.push("Ghi chú: "+k.note);
  return lines.join("\n");
}
function toast(msg,err){
  var t=document.createElement("div");t.className="toast"+(err?" err":"");t.textContent=msg;
  $("toasts").appendChild(t);setTimeout(function(){t.remove();},2600);
}
function copyText(text){
  function fallback(){
    var ta=document.createElement("textarea");ta.value=text;ta.style.cssText="position:fixed;opacity:0;top:0;left:0";
    document.body.appendChild(ta);ta.select();var ok=false;
    try{ok=document.execCommand("copy");}catch(e){}
    ta.remove();return ok;
  }
  if(navigator.clipboard&&window.isSecureContext){
    return navigator.clipboard.writeText(text).then(function(){return true;},function(){return fallback();});
  }
  return Promise.resolve(fallback());
}
function doCopy(text,label){
  copyText(text).then(function(ok){toast(ok?("Đã sao chép "+label):"Không sao chép được, hãy copy thủ công",!ok);});
}
async function api(path,body){
  try{
    var r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body||{})});
    if(r.status===401){location.href="/login";return null;}
    var data=await r.json().catch(function(){return null;});
    if(!r.ok){toast((data&&data.msg)||"Thao tác thất bại",true);return null;}
    return data;
  }catch(e){toast("Lỗi kết nối máy chủ",true);return null;}
}

/* ---------- data + render ---------- */
async function loadKeys(){
  try{
    var r=await fetch("/api/admin/keys");
    if(r.status===401){location.href="/login";return;}
    if(!r.ok)return;
    var data=await r.json();
    KEYS=Object.values(data.keys||{}).sort(function(a,b){return b.created_at-a.created_at;});
    render();
  }catch(e){}
}
function matches(k,terms){
  if(!terms.length)return true;
  var hay=fold([k.key,k.note,k.buyer,k.order_code,k.bound_hwid,k.active_hwid].join(" "));
  return terms.every(function(t){return hay.indexOf(t)>=0;});
}
function render(){
  var now=Date.now()/1000,cnt={all:KEYS.length,active:0,expired:0,locked:0,online:0,orders:0};
  KEYS.forEach(function(k){
    cnt[statusOf(k,now)]++;
    if(isOnline(k,now))cnt.online++;
    if(k.order_code||k.buyer)cnt.orders++;
  });
  ["all","active","expired","locked"].forEach(function(s){$("st-"+s).textContent=cnt[s];});
  $("st-online").textContent=cnt.online;
  $("st-orders").textContent=cnt.orders;
  $("sub-count").textContent="("+KEYS.length+" key · "+cnt.online+" online · "+cnt.orders+" đơn)";
  var terms=fold(query).split(/\s+/).filter(Boolean);
  var list=KEYS.filter(function(k){return (filter==="all"||statusOf(k,now)===filter)&&matches(k,terms);});
  $("count-info").textContent="Hiển thị "+list.length+" / "+KEYS.length+" key";
  var tb=$("tbody");
  if(!list.length){
    tb.innerHTML='<tr><td colspan="8" class="empty">'+(KEYS.length?"Không có key nào khớp bộ lọc.":"Chưa có key nào. Hãy tạo key mới ở phía trên.")+"</td></tr>";
  }else{
    tb.innerHTML=list.map(function(k){
      var st=statusOf(k,now),kk=esc(k.key),on=isOnline(k,now);
      var badge=st==="locked"?'<span class="badge b-lock">Đã khóa</span>':st==="expired"?'<span class="badge b-exp">Hết hạn</span>':'<span class="badge b-ok">Hoạt động</span>';
      var ext=extChoice[k.key]||"24h";
      var opts=[["24h","+24H"],["7d","+7D"],["30d","+1M"],["perm","Vĩnh viễn"]].map(function(o){
        return '<option value="'+o[0]+'"'+(o[0]===ext?" selected":"")+">"+o[1]+"</option>";
      }).join("");
      var sess=k.active_session?'<br>Session: '+esc(k.active_session.slice(0,8))+"...":"";
      var noteHtml=(k.order_code?'<span class="oc">'+highlight(k.order_code,query)+'</span><br>':"")+
        (k.buyer?highlight(k.buyer,query)+"<br>":"")+highlight(k.note||"",query);
      return '<tr'+(fresh[k.key]?' class="fresh"':"")+'>'+
        '<td data-label="Key"><div class="keycell"><code class="key">'+highlight(k.key,query)+'</code><button class="icon-btn" data-act="copy" data-key="'+kk+'" title="Sao chép key">'+COPY_SVG+'</button></div></td>'+
        '<td data-label="Gói">'+esc(DUR_TEXT[k.duration_type]||k.duration_type)+'</td>'+
        '<td data-label="Chế độ">'+esc(MODE_TEXT[k.mode]||k.mode)+'</td>'+
        '<td data-label="Trạng thái">'+badge+'</td>'+
        '<td data-label="Hết hạn"><div>'+esc(fmtDate(k.expires_at))+'</div><div class="sub">'+esc(remainText(k.expires_at,now))+'</div></td>'+
        '<td data-label="HWID"><div class="hw"><span class="dot'+(on?' on':'')+'" title="'+(on?'Đang online':'Ngoại tuyến')+'"></span>'+
        'HWID: '+(k.bound_hwid?highlight(k.bound_hwid,query):"Chưa gắn")+
        '<br>Active: '+esc(k.active_hwid||"-")+
        '<br>Last seen: '+esc(ago(k.last_seen))+sess+'</div></td>'+
        '<td data-label="Đơn / Ghi chú"><div class="hw">'+noteHtml+'</div></td>'+
        '<td data-label="Thao tác"><div class="acts">'+
          '<select data-ext="'+kk+'">'+opts+'</select>'+
          '<button class="btn-blue" data-act="extend" data-key="'+kk+'">Gia hạn</button>'+
          '<button class="btn-warn" data-act="lock" data-key="'+kk+'">'+(k.locked?"Mở khóa":"Khóa")+'</button>'+
          '<button class="btn-red" data-act="reset" data-key="'+kk+'">Reset HWID</button>'+
          '<button class="btn-red" data-act="del" data-key="'+kk+'">Xóa</button>'+
        '</div></td></tr>';
    }).join("");
  }
  fresh={};
  renderOrders();
}

function renderOrders(){
  var list=KEYS.filter(function(k){return k.order_code||k.buyer;});
  $("order-count").textContent="("+list.length+" đơn hàng)";
  var tb=$("order-tbody");
  if(!list.length){
    tb.innerHTML='<tr><td colspan="6" class="empty">Chưa có đơn nào. Nhập <b>người mua</b> khi tạo key để sinh đơn hàng.</td></tr>';
    return;
  }
  tb.innerHTML=list.map(function(k){
    return '<tr>'+
      '<td><code class="key oc">'+esc(k.order_code||"-")+'</code></td>'+
      '<td><code class="key">'+esc(k.key)+'</code></td>'+
      '<td>'+esc(k.buyer||"-")+'</td>'+
      '<td><div>'+esc(fmtDate(k.created_at))+'</div></td>'+
      '<td>'+esc(DUR_TEXT[k.duration_type]||k.duration_type)+'</td>'+
      '<td><button class="btn-blue" data-order="'+esc(k.key)+'">Copy đơn</button></td>'+
    '</tr>';
  }).join("");
}
$("order-tbody").addEventListener("click",function(e){
  var b=e.target.closest("button[data-order]");if(!b)return;
  var k=KEYS.find(function(x){return x.key===b.getAttribute("data-order");});
  if(k)doCopy(orderText(k),"đơn hàng");
});
$("card-orders").addEventListener("click",function(){$("orders").scrollIntoView();});

/* ---------- actions ---------- */
$("tbody").addEventListener("change",function(e){
  var s=e.target.closest("select[data-ext]");if(s)extChoice[s.getAttribute("data-ext")]=s.value;
});
$("tbody").addEventListener("click",async function(e){
  var b=e.target.closest("button[data-act]");if(!b)return;
  var act=b.getAttribute("data-act"),key=b.getAttribute("data-key");
  if(act==="copy"){doCopy(key,"key");return;}
  if(act==="del"&&!confirm("Xóa key "+key+"?"))return;
  var res;b.disabled=true;
  if(act==="extend"){
    var sel=document.querySelector('select[data-ext="'+key+'"]');
    res=await api("/api/admin/extend",{key:key,duration:sel?sel.value:"24h"});
    if(res)toast("Đã gia hạn "+key);
  }else if(act==="lock"){res=await api("/api/admin/toggle_lock",{key:key});if(res)toast(res.locked?"Đã khóa key":"Đã mở khóa key");}
  else if(act==="reset"){res=await api("/api/admin/reset_bind",{key:key});if(res)toast("Đã reset HWID");}
  else if(act==="del"){res=await api("/api/admin/delete",{key:key});if(res)toast("Đã xóa key");}
  b.disabled=false;
  loadKeys();
});

async function createKeys(){
  var btn=$("btn-create"),n=parseInt($("count").value||"1",10);
  if(!(n>=1))n=1;if(n>50)n=50;$("count").value=n;
  btn.disabled=true;
  var res=await api("/api/admin/create",{
    duration:$("dur").value,
    mode:$("mode").value,
    buyer:$("buyer").value.trim(),
    order_code:$("ocode").value.trim(),
    note:$("note").value.trim(),
    count:n
  });
  btn.disabled=false;
  if(!res||!res.ok)return;
  lastCreated=res.created||[];
  lastCreated.forEach(function(k){fresh[k.key]=1;});
  showResult();
  toast("Đã tạo "+lastCreated.length+" key / đơn hàng");
  loadKeys();
}
function showResult(){
  $("r-n").textContent=lastCreated.length;
  $("r-list").innerHTML=lastCreated.map(function(k){
    return '<div class="ord-item">'+
      '<div class="ord-top"><code class="key">'+esc(k.key)+'</code>'+
      '<div class="ord-btns">'+
        '<button class="ghost" data-copy-key="'+esc(k.key)+'">Copy key</button>'+
        '<button class="btn-green" data-copy-order="'+esc(k.key)+'">Copy đơn</button>'+
      '</div></div>'+
      '<pre class="ord-pre">'+esc(orderText(k))+'</pre>'+
    '</div>';
  }).join("");
  $("result").classList.add("show");
}
$("btn-create").addEventListener("click",createKeys);
["buyer","ocode","note"].forEach(function(id){$(id).addEventListener("keydown",function(e){if(e.key==="Enter")createKeys();});});
$("r-list").addEventListener("click",function(e){
  var bk=e.target.closest("button[data-copy-key]");
  if(bk){doCopy(bk.getAttribute("data-copy-key"),"key");return;}
  var bo=e.target.closest("button[data-copy-order]");
  if(bo){
    var k=lastCreated.find(function(x){return x.key===bo.getAttribute("data-copy-order");});
    if(k)doCopy(orderText(k),"đơn hàng");
  }
});
$("r-copyall").addEventListener("click",function(){doCopy(lastCreated.map(function(k){return k.key;}).join("\n"),lastCreated.length+" key");});
$("r-copyorders").addEventListener("click",function(){doCopy(lastCreated.map(orderText).join("\n\n"),lastCreated.length+" đơn hàng");});
$("r-close").addEventListener("click",function(){$("result").classList.remove("show");});

/* ---------- export + purge ---------- */
function download(name,text,mime){
  var blob=new Blob([text],{type:mime});
  var a=document.createElement("a");
  a.href=URL.createObjectURL(blob);a.download=name;
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(function(){URL.revokeObjectURL(a.href);},800);
}
async function exportData(fmt){
  var r=await fetch("/api/admin/export?format="+fmt);
  if(r.status===401){location.href="/login";return;}
  if(!r.ok){toast("Xuất dữ liệu thất bại",true);return;}
  var txt=await r.text();
  var stamp=new Date().toISOString().slice(0,10);
  download("quasar_keys_"+stamp+"."+(fmt==="csv"?"csv":"json"),txt,fmt==="csv"?"text/csv;charset=utf-8":"application/json");
  toast("Đã xuất "+fmt.toUpperCase());
}
$("btn-csv").addEventListener("click",function(){exportData("csv");});
$("btn-json").addEventListener("click",function(){exportData("json");});
$("btn-refresh").addEventListener("click",function(){loadKeys();toast("Đã làm mới dữ liệu");});
$("btn-purge").addEventListener("click",async function(){
  if(!confirm("Xóa toàn bộ key đã hết hạn? Thao tác này không thể hoàn tác."))return;
  var b=$("btn-purge");b.disabled=true;
  var res=await api("/api/admin/purge_expired",{});
  b.disabled=false;
  if(res)toast("Đã xóa "+(res.removed||0)+" key hết hạn");
  loadKeys();
});

/* ---------- filter ---------- */
function setFilter(f){
  filter=f;
  Array.prototype.forEach.call($("seg").children,function(b){b.classList.toggle("on",b.getAttribute("data-f")===f);});
  render();
}
$("seg").addEventListener("click",function(e){var b=e.target.closest("button[data-f]");if(b)setFilter(b.getAttribute("data-f"));});
Array.prototype.forEach.call(document.querySelectorAll(".stat[data-f]"),function(s){
  s.addEventListener("click",function(){setFilter(s.getAttribute("data-f"));$("keys").scrollIntoView();});
});

/* ---------- search + suggestions ---------- */
function getRecent(){try{return JSON.parse(localStorage.getItem(RECENT_KEY)||"[]");}catch(e){return [];}}
function saveRecent(q){
  q=q.trim();if(!q)return;
  var r=getRecent().filter(function(x){return x!==q;});r.unshift(q);
  try{localStorage.setItem(RECENT_KEY,JSON.stringify(r.slice(0,6)));}catch(e){}
}
function buildSuggestions(){
  var q=$("q").value,qf=fold(q.trim());
  suggItems=[];
  if(!qf){
    getRecent().forEach(function(t){suggItems.push({type:"Gần đây",text:t,mono:false});});
    return true;
  }
  var seen={};
  for(var i=0;i<KEYS.length&&suggItems.length<7;i++){
    var k=KEYS[i];
    [["Key",k.key,true],["Đơn",k.order_code,true],["Khách",k.buyer,false],["Ghi chú",k.note,false],["HWID",k.bound_hwid,true]].forEach(function(f){
      if(!f[1]||suggItems.length>=7)return;
      var id=f[0]+"|"+f[1];
      if(!seen[id]&&fold(f[1]).indexOf(qf)>=0){seen[id]=1;suggItems.push({type:f[0],text:f[1],mono:f[2]});}
    });
  }
  return false;
}
function renderSugg(){
  var recentMode=buildSuggestions(),box=$("sugg");
  if(!suggItems.length){box.classList.remove("show");return;}
  suggIdx=-1;
  var head=recentMode?'<div class="gh"><span>Tìm gần đây</span><a id="clr-recent">Xóa lịch sử</a></div>':"";
  box.innerHTML=head+suggItems.map(function(s,i){
    return '<div class="si" data-i="'+i+'"><span class="t">'+esc(s.type)+'</span><span class="tx'+(s.mono?" m":"")+'">'+(recentMode?esc(s.text):highlight(s.text,$("q").value))+'</span></div>';
  }).join("");
  box.classList.add("show");
}
function closeSugg(){$("sugg").classList.remove("show");suggIdx=-1;}
function applyQuery(v){
  query=v;$("q").value=v;$("search").classList.toggle("has",!!v);render();
}
function pick(i){
  var s=suggItems[i];if(!s)return;
  applyQuery(s.text);saveRecent(s.text);closeSugg();
}
function markActive(){
  Array.prototype.forEach.call($("sugg").querySelectorAll(".si"),function(el,i){el.classList.toggle("act",i===suggIdx);});
}
$("q").addEventListener("input",function(){applyQuery(this.value);renderSugg();});
$("q").addEventListener("focus",renderSugg);
$("q").addEventListener("keydown",function(e){
  var open=$("sugg").classList.contains("show"),n=suggItems.length;
  if(e.key==="ArrowDown"&&n){e.preventDefault();if(!open)renderSugg();suggIdx=(suggIdx+1)%n;markActive();}
  else if(e.key==="ArrowUp"&&n){e.preventDefault();suggIdx=(suggIdx-1+n)%n;markActive();}
  else if(e.key==="Enter"){if(open&&suggIdx>=0)pick(suggIdx);else{saveRecent(this.value);closeSugg();}}
  else if(e.key==="Escape"){closeSugg();}
});
$("sugg").addEventListener("mousedown",function(e){
  e.preventDefault();
  if(e.target.id==="clr-recent"){try{localStorage.removeItem(RECENT_KEY);}catch(x){}closeSugg();return;}
  var it=e.target.closest(".si");if(it)pick(parseInt(it.getAttribute("data-i"),10));
});
$("q-clear").addEventListener("click",function(){applyQuery("");$("q").focus();renderSugg();});
document.addEventListener("click",function(e){if(!e.target.closest("#search"))closeSugg();});

/* ---------- nav scroll spy ---------- */
var navLinks=Array.prototype.slice.call($("nav").querySelectorAll("a"));
function spy(){
  var cur=navLinks[0],y=window.scrollY+110;
  navLinks.forEach(function(a){var s=document.querySelector(a.getAttribute("href"));if(s&&s.offsetTop<=y)cur=a;});
  navLinks.forEach(function(a){a.classList.toggle("on",a===cur);});
}
window.addEventListener("scroll",spy,{passive:true});

/* ---------- đổi mật khẩu: hiện/ẩn từng ô + độ mạnh + khớp ---------- */
function pwToggle(id){
  var inp=$(id),btn=document.querySelector('.pw-eye[data-for="'+id+'"]');
  var show=inp.type==="password";
  inp.type=show?"text":"password";
  if(btn)btn.classList.toggle("on",show);
}
Array.prototype.forEach.call(document.querySelectorAll(".pw-eye"),function(b){
  b.addEventListener("click",function(){pwToggle(b.getAttribute("data-for"));});
});
function pwStrength(v){
  var s=0;
  if(v.length>=8)s++;
  if(/[A-Z]/.test(v))s++;
  if(/[0-9]/.test(v))s++;
  if(/[^A-Za-z0-9]/.test(v))s++;
  return s;
}
var PW_LABEL=["","Yếu","Trung bình","Khá","Mạnh"];
function paintPw(){
  var v=$("pw-new").value,s=pwStrength(v);
  var bar=$("pw-bar");bar.className="b"+s;bar.style.width=(s/4*100)+"%";
  $("pw-strength-text").textContent=v?PW_LABEL[s]:"";
  document.querySelectorAll(".pw-rules li").forEach(function(li){
    var r=li.getAttribute("data-r"),ok=false;
    if(r==="len")ok=v.length>=8;
    else if(r==="up")ok=/[A-Z]/.test(v);
    else if(r==="num")ok=/[0-9]/.test(v);
    else if(r==="sym")ok=/[^A-Za-z0-9]/.test(v);
    li.classList.toggle("ok",ok);
  });
  var v2=$("pw-new2").value,m=$("pw-match");
  if(!v2){m.textContent="";m.className="match";}
  else if(v2===v){m.textContent="Khớp mật khẩu ✓";m.className="match ok";}
  else{m.textContent="Mật khẩu nhập lại chưa khớp ✗";m.className="match bad";}
}
$("pw-new").addEventListener("input",paintPw);
$("pw-new2").addEventListener("input",paintPw);
async function changePw(){
  var o=$("pw-old").value,n=$("pw-new").value,n2=$("pw-new2").value;
  if(!o||!n){toast("Hãy nhập đầy đủ các ô mật khẩu",true);return;}
  if(n.length<8){toast("Mật khẩu mới tối thiểu 8 ký tự",true);return;}
  if(n!==n2){toast("Mật khẩu nhập lại không khớp",true);return;}
  var btn=$("btn-pw");btn.disabled=true;
  var res=await api("/api/admin/change_password",{old_password:o,new_password:n});
  btn.disabled=false;
  if(res&&res.ok){
    ["pw-old","pw-new","pw-new2"].forEach(function(id){$(id).value="";});
    paintPw();
    toast("Đã đổi mật khẩu thành công");
  }
}
$("btn-pw").addEventListener("click",changePw);
["pw-old","pw-new","pw-new2"].forEach(function(id){$(id).addEventListener("keydown",function(e){if(e.key==="Enter")changePw();});});

loadKeys();
setInterval(function(){
  var a=document.activeElement;
  if(a&&(a.tagName==="SELECT"||a.id==="q"||a.tagName==="TEXTAREA"))return;
  loadKeys();
},5000);
})();
</script>
</body>
</html>
"""

REMOTE_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<meta name="color-scheme" content="dark">
<title>QUASAR REMOTE - {{ sid }}</title>
<style>
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--blue:#3b82f6;--danger:#f0524f;--warn:#e0a030;--ok:#3fb950;--mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px;min-height:100vh;padding-bottom:86px}
body::before{content:"";position:fixed;inset:0;background:radial-gradient(700px 320px at 50% -10%,rgba(25,227,177,.10),transparent 60%);pointer-events:none}
.topbar{position:sticky;top:0;z-index:30;background:rgba(11,15,20,.9);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.topin{max-width:760px;margin:0 auto;padding:12px 16px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.brand{font-weight:800;letter-spacing:.12em}
.brand span{color:var(--accent)}
.meta{display:flex;align-items:center;gap:12px;margin-left:auto;flex-wrap:wrap}
.syn{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)}
.syn .dot{width:8px;height:8px;border-radius:50%;background:var(--muted)}
.syn.ok .dot{background:var(--ok);box-shadow:0 0 7px rgba(63,185,80,.8)}
.syn.bad .dot{background:var(--danger)}
.remain{font-size:12px;color:var(--accent);font-weight:600;font-family:var(--mono)}
.switch{position:relative;width:48px;height:27px;background:var(--border);border:0;border-radius:999px;cursor:pointer;transition:background .2s;flex:none}
.switch.on{background:var(--accent)}
.switch::after{content:"";position:absolute;top:3px;left:3px;width:21px;height:21px;border-radius:50%;background:#fff;transition:left .2s}
.switch.on::after{left:24px}
.masterlab{font-size:12px;color:var(--muted)}
.wrap{max-width:760px;margin:0 auto;padding:16px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:14px;margin-bottom:14px}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:10px;font-weight:700}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:9px 4px;border-bottom:1px solid #1a2330}
.row:last-child{border-bottom:0}
.lbl{font-size:13px;color:var(--text)}
.lbl small{display:block;color:var(--muted);font-size:11px}
.ctl{display:flex;align-items:center;gap:10px;flex:none}
.numctl{display:flex;align-items:center;gap:8px}
input[type=range]{width:120px;accent-color:var(--accent)}
input[type=number]{width:74px;background:var(--bg);color:var(--accent);border:1px solid var(--border);border-radius:8px;padding:6px 8px;font-size:12px;text-align:center;font-family:var(--mono)}
select{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 9px;font-size:12px;max-width:220px}
.badge{background:rgba(25,227,177,.12);color:var(--accent);border:1px solid rgba(25,227,177,.3);padding:3px 9px;border-radius:999px;font-size:11px;font-weight:700;font-family:var(--mono)}
.key-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(96px,1fr));gap:6px;margin-top:10px}
.key-btn{background:var(--surface2);color:var(--muted);border:1px solid var(--border);padding:9px 6px;font-size:12px;border-radius:9px;text-align:center;cursor:pointer;transition:.15s}
.key-btn.active{background:rgba(25,227,177,.14);color:var(--accent);border-color:var(--accent);font-weight:700}
.err-card{text-align:center;padding:34px 18px;color:var(--warn);line-height:1.7}
.footer{position:fixed;left:0;right:0;bottom:0;background:rgba(11,15,20,.92);backdrop-filter:blur(10px);border-top:1px solid var(--border);padding:10px 16px}
.footin{max-width:760px;margin:0 auto;display:flex;align-items:center;gap:12px;justify-content:space-between}
.footin .hint{font-size:11px;color:var(--muted)}
#btn-reset{background:rgba(224,160,48,.12);border:1px solid rgba(224,160,48,.4);color:#f0b84a;padding:8px 14px;border-radius:9px;font-size:12px;font-weight:700;cursor:pointer}
#btn-reset:active{filter:brightness(1.2)}
#toast{position:fixed;left:50%;bottom:70px;transform:translateX(-50%);background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:9px 14px;border-radius:10px;font-size:12px;opacity:0;transition:opacity .25s;pointer-events:none;z-index:50}
#toast.show{opacity:1}
@media(max-width:560px){input[type=range]{width:90px}select{max-width:150px}.row{flex-wrap:wrap}}
</style>
</head>
<body>
<header class="topbar"><div class="topin">
  <div class="brand">QUASAR <span>REMOTE</span></div>
  <label class="masterlab">Tổng</label>
  <button class="switch" id="master-sw" aria-label="Công tắc tổng"></button>
  <div class="meta">
    <span class="remain" id="remain">…</span>
    <span class="syn" id="syn"><span class="dot"></span><span id="syn-text">Đang tải…</span></span>
  </div>
</div></header>

<main class="wrap" id="c"></main>

<footer class="footer"><div class="footin">
  <span class="hint" id="last-sync">Chưa đồng bộ</span>
  <button id="btn-reset">Khôi phục mặc định</button>
</div></footer>
<div id="toast"></div>

<script>
const SID={{ sid | tojson }};
const TOK={{ tok | tojson }};
const qBase='sid='+encodeURIComponent(SID)+'&tok='+encodeURIComponent(TOK);
let cfg={};
const controls={};
const sections=[
{t:'CHỨC NĂNG TỔNG',items:[]},
{t:'MAP PHÍM AIM (CHUỘT + BÀN PHÍM)',ty:'aim_key'},
{t:'VỊ TRÍ AIM',k:'aim_position',ty:'sel',o:['Đầu','Cổ','Ngực','Bụng','Đùi']},
{t:'VÙNG NHẬN DIỆN',items:[
{k:'pov_radius',l:'Bán kính POV',ty:'num',min:20,max:400,st:1},
{k:'pov_detect_mult',l:'Hệ số ND',ty:'num',min:1,max:4,st:0.05},
{k:'pov_detect_y_scale',l:'Co giãn Y',ty:'num',min:0.5,max:3,st:0.05},
{k:'sticky_out_pov_px',l:'Đệm ngoài POV',ty:'num',min:0,max:400,st:5},
{k:'eye_crop_ratio',l:'Crop màn hình',ty:'num',min:0.2,max:1,st:0.01},
{k:'yolo_conf',l:'Conf YOLO',ty:'num',min:0.01,max:0.9,st:0.01},
{k:'yolo_iou',l:'IoU YOLO',ty:'num',min:0.1,max:0.9,st:0.05}
]},
{t:'THÔNG SỐ AIM',items:[
{k:'aim_speed',l:'Tốc độ aim',ty:'num',min:0.05,max:100,st:0.5},
{k:'smooth',l:'Làm mượt',ty:'num',min:0.01,max:2,st:0.01},
{k:'deadzone',l:'Deadzone',ty:'num',min:0,max:5,st:0.05},
{k:'lock_zone',l:'Lock zone',ty:'num',min:0.1,max:10,st:0.1},
{k:'velocity_predict',l:'Dự đoán VT',ty:'num',min:0,max:3,st:0.05},
{k:'y_gain_scale',l:'Hệ số Y',ty:'num',min:0.1,max:5,st:0.05},
{k:'y_smooth_factor',l:'Y smooth',ty:'num',min:0.05,max:1,st:0.05}
]},
{t:'BẬT / TẮT',items:[
{k:'aim_only_when_firing',l:'Aim khi đang bắn',ty:'bool'},
{k:'fast_aim_when_firing',l:'Fast aim',ty:'bool'},
{k:'y_axis_lock_enable',l:'Khóa trục Y',ty:'bool'},
{k:'stable_y_enable',l:'Ổn định Y',ty:'bool'},
{k:'anti_jitter_enable',l:'Chống giật',ty:'bool'},
{k:'hard_sticky_enable',l:'Bám chặt mục tiêu',ty:'bool'},
{k:'osks_enable',l:'OSKS',ty:'bool'},
{k:'noricoi_enable',l:'Noricoi',ty:'bool'}
]}
];
const c=document.getElementById('c');
function h(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e;}
let toastTimer=null;
function toast(msg){const t=document.getElementById('toast');t.textContent=msg;t.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.classList.remove('show'),1800);}

function setVal(k,v){
  fetch('/api/remote/set?'+qBase+'&key='+encodeURIComponent(k)+'&val='+encodeURIComponent(v))
    .then(r=>{if(r.ok)cfg[k]=v;}).catch(()=>{});
}
function applyAimKeyUI(vk,name){
  cfg.aim_key_custom_vk=vk; cfg.aim_key_custom_name=name; cfg.aim_key_mode='Tùy chỉnh';
  const a=controls.aim; if(!a)return;
  a.sel.value=String(vk);
  a.badge.textContent=name+' ('+vk+')';
  Object.keys(a.btns).forEach(k=>{
    a.btns[k].classList.toggle('active',parseInt(k,10)===parseInt(vk,10));
  });
}
function setAimKey(vk){
  fetch('/api/remote/set?'+qBase+'&key=aim_key_custom_vk&val='+encodeURIComponent(parseInt(vk,10)))
    .then(r=>r.ok?r.json():null).then(d=>{if(d&&d.ok&&d.config)applyAimKeyUI(d.config.aim_key_custom_vk,d.config.aim_key_custom_name);});
}

function build(){
  c.innerHTML='';
  Object.keys(controls).forEach(k=>delete controls[k]);
  sections.forEach(sec=>{
    const card=h('div','card');card.appendChild(h('h2','',sec.t));
    if(sec.ty==='aim_key'){
      const row=h('div','row');
      row.appendChild(h('span','lbl','Phím aim hiện tại'));
      const ctl=h('div','ctl');
      const badge=h('span','badge','');
      const sel=document.createElement('select');
      (cfg.aim_keys_all||[]).forEach(item=>{
        const opt=document.createElement('option');opt.value=String(item.vk);
        opt.textContent=item.name+' ['+item.hex+']';
        if(parseInt(item.vk,10)===parseInt(cfg.aim_key_custom_vk||6,10))opt.selected=true;
        sel.appendChild(opt);
      });
      sel.onchange=()=>setAimKey(sel.value);
      ctl.appendChild(badge);ctl.appendChild(sel);row.appendChild(ctl);card.appendChild(row);
      const grid=h('div','key-grid');const btns={};
      (cfg.aim_keys_all||[]).forEach(item=>{
        const kb=h('button','key-btn'+(parseInt(item.vk,10)===parseInt(cfg.aim_key_custom_vk||6,10)?' active':''),item.name);
        kb.onclick=()=>setAimKey(item.vk);
        grid.appendChild(kb);btns[item.vk]=kb;
      });
      card.appendChild(grid);
      controls.aim={sel,badge,btns};
      applyAimKeyUI(parseInt(cfg.aim_key_custom_vk||6,10),cfg.aim_key_custom_name||'Chuột Phụ 2');
    }else if(sec.ty==='sel'){
      const row=h('div','row');row.appendChild(h('span','lbl','Vị trí mục tiêu'));
      const s=document.createElement('select');
      sec.o.forEach(opt=>{
        const o=document.createElement('option');o.value=opt;o.textContent=opt;
        if(cfg[sec.k]===opt)o.selected=true;s.appendChild(o);
      });
      s.onchange=()=>{cfg[sec.k]=s.value;setVal(sec.k,s.value);};
      row.appendChild(s);card.appendChild(row);
      controls[sec.k]={kind:'sel',el:s};
    }else{
      (sec.items||[]).forEach(it=>{
        const row=h('div','row');
        row.appendChild(h('span','lbl',it.l));
        const ctl=h('div','ctl');
        if(it.ty==='num'){
          const wrap=h('div','numctl');
          const range=document.createElement('input');range.type='range';range.min=it.min;range.max=it.max;range.step=it.st;range.value=cfg[it.k];
          const num=document.createElement('input');num.type='number';num.min=it.min;num.max=it.max;num.step=it.st;num.value=cfg[it.k];
          const commit=v=>{v=Math.min(it.max,Math.max(it.min,parseFloat(v)||it.min));range.value=v;num.value=v;setVal(it.k,v);};
          range.oninput=()=>{num.value=range.value;};
          range.onchange=()=>commit(range.value);
          num.onchange=()=>commit(num.value);
          wrap.appendChild(range);wrap.appendChild(num);ctl.appendChild(wrap);
          controls[it.k]={kind:'num',range,num};
        }else if(it.ty==='bool'){
          const b=h('button','switch'+(cfg[it.k]?' on':''));
          b.setAttribute('aria-pressed',!!cfg[it.k]);
          b.onclick=()=>{const nv=!cfg[it.k];cfg[it.k]=nv;paintBool(it.k,b);setVal(it.k,nv);};
          ctl.appendChild(b);
          controls[it.k]={kind:'bool',el:b};
        }
        row.appendChild(ctl);card.appendChild(row);
      });
    }
    c.appendChild(card);
  });
  const ms=document.getElementById('master-sw');
  ms.classList.toggle('on',!!cfg.master_enable);
  ms.setAttribute('aria-pressed',!!cfg.master_enable);
  controls.master_enable={kind:'bool',el:ms};
}
function paintBool(k,b){
  const ctl=controls[k];if(!ctl)return;
  const el=b||ctl.el;
  el.classList.toggle('on',!!cfg[k]);
  el.setAttribute('aria-pressed',!!cfg[k]);
}
function paintAll(){
  Object.keys(controls).forEach(k=>{
    const ctl=controls[k];if(!ctl)return;
    const ae=document.activeElement;
    if(ctl.kind==='bool'){ctl.el.classList.toggle('on',!!cfg[k]);ctl.el.setAttribute('aria-pressed',!!cfg[k]);}
    else if(ctl.kind==='num'){
      if(ae!==ctl.range&&ae!==ctl.num){ctl.range.value=cfg[k];ctl.num.value=cfg[k];}
    }else if(ctl.kind==='sel'&&ae!==ctl.el){ctl.el.value=cfg[k];}
  });
}
function fmtRemain(sec){
  if(sec===null||sec===undefined)return 'Vĩnh viễn';
  if(sec<=0)return 'Hết hạn';
  const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60);
  if(d>0)return 'Còn '+d+'d '+h+'h';
  if(h>0)return 'Còn '+h+'h '+m+'p';
  return 'Còn '+Math.max(1,m)+'p';
}
function setSync(ok){
  const el=document.getElementById('syn');
  el.classList.toggle('ok',ok);el.classList.toggle('bad',!ok);
  document.getElementById('syn-text').textContent=ok?'Đồng bộ':'Mất kết nối';
}
function poll(){
  fetch('/api/remote/get?'+qBase).then(r=>{if(!r.ok)throw 0;return r.json();}).then(d=>{
    if(!d||!d.ok||!d.config)throw 0;
    const oldVk=parseInt(cfg.aim_key_custom_vk||0,10);
    cfg=d.config;
    paintAll();
    document.getElementById('remain').textContent=fmtRemain(d.remaining_seconds);
    if(oldVk!==parseInt(cfg.aim_key_custom_vk||0,10))applyAimKeyUI(cfg.aim_key_custom_vk,cfg.aim_key_custom_name||'Chuột Phụ 2');
    setSync(true);
    const now=new Date();
    document.getElementById('last-sync').textContent='Đồng bộ lúc '+now.toLocaleTimeString('vi-VN');
  }).catch(()=>setSync(false));
}
document.getElementById('master-sw').addEventListener('click',function(){
  const nv=!cfg.master_enable;cfg.master_enable=nv;paintBool('master_enable');setVal('master_enable',nv);
  toast(nv?'Đã bật công tắc tổng':'Đã tắt công tắc tổng');
});
document.getElementById('btn-reset').addEventListener('click',function(){
  if(!confirm('Khôi phục toàn bộ cài đặt về mặc định?'))return;
  fetch('/api/remote/reset?'+qBase).then(r=>r.json()).then(d=>{
    if(d&&d.ok){cfg=d.config;build();setSync(true);toast('Đã khôi phục mặc định');}
  }).catch(()=>toast('Không kết nối được máy chủ'));
});
fetch('/api/remote/get?'+qBase).then(r=>{if(!r.ok)throw 0;return r.json();})
  .then(d=>{
    if(!d||!d.ok||!d.config)throw 0;
    cfg=d.config;build();
    document.getElementById('remain').textContent=fmtRemain(d.remaining_seconds);
    setSync(true);
    setInterval(poll,1500);
  })
  .catch(()=>{
    c.innerHTML='<div class="card err-card">Phiên không hợp lệ hoặc key đã hết hạn.<br>Vui lòng quét lại QR / mở lại link từ client.</div>';
    setSync(false);
  });
</script>
</body>
</html>
"""

# --------------------------------------------------------------------------- #
# Routes - admin auth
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


# --------------------------------------------------------------------------- #
# Routes - admin API
# --------------------------------------------------------------------------- #


@app.route("/api/admin/keys")
def api_admin_keys():
    if not is_admin():
        return jsonify({"ok": False}), 401
    return jsonify(load_db())


@app.route("/api/admin/export")
def api_admin_export():
    if not is_admin():
        return jsonify({"ok": False}), 401
    fmt = request.args.get("format", "csv").lower()
    db = load_db()
    keys = list(db["keys"].values())

    if fmt == "json":
        payload = json.dumps(keys, ensure_ascii=False, indent=2)
        return Response(payload, mimetype="application/json; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="quasar_keys.json"'})

    buf = io.StringIO()
    buf.write("\ufeff")  # BOM để Excel hiển thị tiếng Việt đúng
    w = csv.writer(buf)
    w.writerow(["key", "order_code", "buyer", "duration_type", "mode", "locked",
                "created_at", "expires_at", "bound_hwid", "active_hwid",
                "last_seen", "note"])
    for k in keys:
        w.writerow([k.get("key"), k.get("order_code") or "", k.get("buyer") or "",
                    k.get("duration_type"), k.get("mode"),
                    int(bool(k.get("locked"))), k.get("created_at"), k.get("expires_at"),
                    k.get("bound_hwid") or "", k.get("active_hwid") or "",
                    k.get("last_seen"), k.get("note") or ""])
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
        count = int(body.get("count", 1))
    except (TypeError, ValueError):
        count = 1
    count = max(1, min(50, count))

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
            db["keys"][code] = {
                "key": code,
                "duration_type": dur,
                "mode": mode,
                "locked": False,
                "created_at": now,
                "expires_at": exp,
                "bound_hwid": None,
                "active_hwid": None,
                "active_session": None,
                "last_seen": None,
                "buyer": buyer,
                "order_code": oc,
                "note": note or buyer,
            }
            created.append({
                "key": code,
                "buyer": buyer,
                "order_code": oc,
                "created_at": now,
                "expires_at": exp,
                "duration_type": dur,
                "mode": mode,
                "note": note or buyer,
            })

    _mutate_db(handler)
    return jsonify({"ok": True, "created": created})


@app.route("/api/admin/extend", methods=["POST"])
def api_admin_extend():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()
    dur = body.get("duration", "24h")
    if dur not in DURATION_MAP:
        return jsonify({"ok": False, "msg": "Gói không hợp lệ"}), 400

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return None
        now = time.time()
        sec = DURATION_MAP[dur]
        if sec is None:
            item["duration_type"] = "perm"
            item["expires_at"] = None
        else:
            base = item["expires_at"] if (item["expires_at"] and item["expires_at"] > now) else now
            item["expires_at"] = base + sec
            item["duration_type"] = dur
        return True

    ok = _mutate_db(handler)
    if ok is None:
        return jsonify({"ok": False, "msg": "Không tìm thấy key"}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/toggle_lock", methods=["POST"])
def api_admin_toggle_lock():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()
    state = {}

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return False
        item["locked"] = not bool(item.get("locked", False))
        state["locked"] = item["locked"]
        return True

    if not _mutate_db(handler):
        return jsonify({"ok": False, "msg": "Không tìm thấy key"}), 404
    return jsonify({"ok": True, "locked": state.get("locked")})


@app.route("/api/admin/reset_bind", methods=["POST"])
def api_admin_reset_bind():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()

    def handler(db):
        item = db["keys"].get(key)
        if not item:
            return False
        item["bound_hwid"] = None
        item["active_hwid"] = None
        item["active_session"] = None
        return True

    if not _mutate_db(handler):
        return jsonify({"ok": False, "msg": "Không tìm thấy key"}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/delete", methods=["POST"])
def api_admin_delete():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()

    def handler(db):
        db["keys"].pop(key, None)
        return True

    _mutate_db(handler)
    return jsonify({"ok": True})


@app.route("/api/admin/purge_expired", methods=["POST"])
def api_admin_purge_expired():
    if not is_admin():
        return jsonify({"ok": False}), 401
    removed = []

    def handler(db):
        now = time.time()
        for code, item in list(db["keys"].items()):
            exp = item.get("expires_at")
            if exp is not None and now >= float(exp):
                removed.append(code)
                del db["keys"][code]
        return len(removed)

    n = _mutate_db(handler)
    return jsonify({"ok": True, "removed": n})


@app.route("/api/admin/change_password", methods=["POST"])
def api_admin_change_password():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    old = str(body.get("old_password", ""))
    new = str(body.get("new_password", ""))
    if not verify_admin_password(old):
        return jsonify({"ok": False, "msg": "Mật khẩu hiện tại không đúng."}), 400
    if len(new) < MIN_PASS_LEN or len(new) > 128:
        return jsonify({"ok": False, "msg": f"Mật khẩu mới phải từ {MIN_PASS_LEN} đến 128 ký tự."}), 400
    if new == old:
        return jsonify({"ok": False, "msg": "Mật khẩu mới phải khác mật khẩu hiện tại."}), 400
    _save_admin_hash(generate_password_hash(new))
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- #
# Routes - client verify / heartbeat
# --------------------------------------------------------------------------- #


def _check_key_validity(item, now):
    if not item:
        return False, "Key không tồn tại."
    if item.get("locked"):
        return False, "Key đã bị khóa."
    exp = item.get("expires_at")
    if exp is not None and now >= float(exp):
        return False, "Key đã hết hạn."
    return True, "OK"


def _coerce_val(cur, val_str):
    if isinstance(cur, bool):
        return str(val_str).lower() in ("true", "1", "yes", "on")
    if isinstance(cur, int) and not isinstance(cur, bool):
        return int(float(val_str))
    if isinstance(cur, float):
        return float(val_str)
    return str(val_str)


@app.route("/api/verify", methods=["POST"])
def api_verify():
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip().upper()
    hwid = str(body.get("hwid", "")).strip()
    if not key or not hwid:
        return jsonify({"ok": False, "msg": "Thiếu key hoặc HWID."})

    now = time.time()
    mode_hint = {}

    def handler(db):
        item = db["keys"].get(key)
        ok, msg = _check_key_validity(item, now)
        if not ok:
            mode_hint["msg"] = msg
            return None
        mode = item.get("mode", "single_hwid")
        if mode == "single_hwid":
            bound = item.get("bound_hwid")
            if bound and bound != hwid:
                mode_hint["msg"] = "Key đã khóa cứng cho thiết bị khác."
                return None
            item["bound_hwid"] = hwid
            item["active_hwid"] = hwid
        else:
            item["active_hwid"] = hwid

        new_session = str(uuid.uuid4())
        item["active_session"] = new_session
        item["last_seen"] = now

        sid = str(body.get("remote_sid", "")).strip() or uuid.uuid4().hex[:10]
        tok = str(body.get("remote_tok", "")).strip() or secrets.token_urlsafe(12)
        incoming_cfg = body.get("config") if isinstance(body.get("config"), dict) else {}

        rem_entry = db["remotes"].get(sid)
        if not rem_entry:
            cfg_merged = DEFAULT_REMOTE_CFG.copy()
            for k, v in incoming_cfg.items():
                if k in cfg_merged:
                    cfg_merged[k] = v
            db["remotes"][sid] = {
                "sid": sid,
                "tok": tok,
                "key": key,
                "hwid": hwid,
                "updated_at": now,
                "config": cfg_merged,
            }
        else:
            rem_entry["tok"] = tok
            rem_entry["key"] = key
            rem_entry["hwid"] = hwid
            rem_entry["updated_at"] = now
            if incoming_cfg:
                for k, v in incoming_cfg.items():
                    if k in rem_entry["config"]:
                        rem_entry["config"][k] = v

        mode_hint.update({"item": item, "sid": sid, "tok": tok,
                          "mode": mode, "session": new_session})
        return True

    res = _mutate_db(handler)
    if res is None:
        return jsonify({"ok": False, "msg": mode_hint.get("msg", "Xác thực thất bại.")})

    item, sid = mode_hint["item"], mode_hint["sid"]
    exp = item.get("expires_at")
    rem = None if exp is None else max(0.0, float(exp) - now)
    db = load_db()
    return jsonify({
        "ok": True,
        "msg": "Xác thực thành công.",
        "session_token": mode_hint["session"],
        "expires_at": exp,
        "remaining_seconds": rem,
        "mode": mode_hint["mode"],
        "remote_sid": sid,
        "remote_tok": mode_hint["tok"],
        "config": db["remotes"][sid]["config"],
    })


@app.route("/api/heartbeat", methods=["POST"])
def api_heartbeat():
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip().upper()
    hwid = str(body.get("hwid", "")).strip()
    sess = str(body.get("session_token", "")).strip()

    now = time.time()
    out = {}

    def handler(db):
        item = db["keys"].get(key)
        ok, msg = _check_key_validity(item, now)
        if not ok:
            out["msg"] = msg
            return None
        mode = item.get("mode", "single_hwid")
        if mode == "single_hwid":
            if item.get("bound_hwid") and item.get("bound_hwid") != hwid:
                out["msg"] = "Sai thiết bị HWID."
                return None
        else:
            if item.get("active_session") and item.get("active_session") != sess:
                out["msg"] = "Tài khoản đã đăng nhập trên thiết bị khác."
                out["kicked"] = True
                return None

        item["last_seen"] = now
        sid = str(body.get("remote_sid", "")).strip()
        incoming_cfg = body.get("config") if isinstance(body.get("config"), dict) else {}
        remote_cfg_out = None
        if sid and sid in db["remotes"]:
            rem_entry = db["remotes"][sid]
            if incoming_cfg:
                for k, v in incoming_cfg.items():
                    if k in rem_entry["config"]:
                        rem_entry["config"][k] = v
                rem_entry["updated_at"] = now
            remote_cfg_out = rem_entry["config"]
        out["config"] = remote_cfg_out
        out["expires_at"] = item.get("expires_at")
        return True

    res = _mutate_db(handler)
    if res is None:
        return jsonify({"ok": False, "msg": out.get("msg", "Heartbeat thất bại."),
                        "kicked": out.get("kicked", False)})
    exp = out.get("expires_at")
    rem = None if exp is None else max(0.0, float(exp) - now)
    return jsonify({
        "ok": True,
        "expires_at": exp,
        "remaining_seconds": rem,
        "config": out.get("config"),
    })


# --------------------------------------------------------------------------- #
# Routes - remote config page / API
# --------------------------------------------------------------------------- #


@app.route("/remote")
def remote_page():
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    db = load_db()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return "<h3 style='font-family:sans-serif;color:#f0524f;padding:20px'>QR không hợp lệ.</h3>", 403
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    if not ok:
        return "<h3 style='font-family:sans-serif;color:#e0a030;padding:20px'>Key đã hết hạn hoặc bị khóa.</h3>", 403
    return render_template_string(REMOTE_HTML, sid=sid, tok=tok)


def _auth_remote(db):
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return None, None
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    if not ok:
        return None, None
    return rem, key_item


@app.route("/api/remote/get")
def api_remote_get():
    db = load_db()
    rem, key_item = _auth_remote(db)
    if not rem:
        return jsonify({"ok": False}), 403
    exp = key_item.get("expires_at")
    now_t = time.time()
    rem_sec = None if exp is None else max(0.0, float(exp) - now_t)
    return jsonify({"ok": True, "config": rem.get("config", DEFAULT_REMOTE_CFG),
                    "remaining_seconds": rem_sec})


@app.route("/api/remote/set")
def api_remote_set():
    key_param = request.args.get("key", "").strip()
    val_str = request.args.get("val", "")

    def handler(db):
        rem, _ = _auth_remote(db)
        if not rem:
            return None
        cfg = rem.setdefault("config", DEFAULT_REMOTE_CFG.copy())
        if key_param in cfg:
            cfg[key_param] = _coerce_val(cfg[key_param], val_str)
            rem["updated_at"] = time.time()
        return cfg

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


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    if not os.environ.get("ADMIN_PASS"):
        logger.warning("⚠ Đang dùng mật khẩu admin MẶC ĐỊNH — hãy đặt biến môi trường ADMIN_PASS trước khi deploy!")
    if not _use_pg():
        logger.info("Lưu trữ file JSON: %s (đặt DATABASE_URL để dùng PostgreSQL)", DB_FILE)
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    logger.info("QUASAR Key Server chạy tại http://%s:%s", host, port)
    app.run(host=host, port=port, debug=False)
