import os
import json
import time
import uuid
import secrets
import threading
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

DB_FILE = "keys_db.json"
DB_LOCK = threading.Lock()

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
        except Exception:
            return {"keys": {}, "remotes": {}}

    with DB_LOCK:
        if not os.path.exists(DB_FILE):
            return {"keys": {}, "remotes": {}}
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if "keys" not in data:
                    data["keys"] = {}
                if "remotes" not in data:
                    data["remotes"] = {}
                return data
        except Exception:
            return {"keys": {}, "remotes": {}}

def save_db(data):
    if _use_pg():
        _pg_set_json("keys_db", data)
        return

    with DB_LOCK:
        with open(DB_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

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

def generate_key_code(prefix="QUASAR"):
    raw = secrets.token_hex(4).upper()
    return f"{prefix}-{raw[:4]}-{raw[4:]}"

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
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(900px 500px at 50% -10%,rgba(25,227,177,.14),transparent 60%),var(--bg)}
.box{width:100%;max-width:380px;background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:32px 28px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
.logo{width:48px;height:48px;border-radius:12px;background:var(--accent);display:grid;place-items:center;margin:0 auto 14px}
h2{margin:0;text-align:center;font-size:20px;letter-spacing:.12em}
h2 span{color:var(--accent)}
.sub{text-align:center;color:var(--muted);font-size:13px;margin:6px 0 24px}
label{display:block;font-size:12px;color:var(--muted);margin:14px 0 6px}
.field{position:relative}
input{width:100%;padding:11px 12px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);font:inherit;font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(25,227,177,.15)}
.eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--muted);cursor:pointer;padding:6px 8px;font-size:12px;font-family:inherit}
.eye:hover{color:var(--text)}
button.go{width:100%;margin-top:22px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:#04120d;font:inherit;font-weight:700;font-size:14px;cursor:pointer;transition:filter .15s,transform .05s}
button.go:hover{filter:brightness(1.08)}
button.go:active{transform:translateY(1px)}
.err{margin-top:16px;padding:10px 12px;border-radius:10px;background:rgba(240,82,79,.1);border:1px solid rgba(240,82,79,.35);color:#ff8a87;font-size:13px;text-align:center}
</style>
</head>
<body>
<div class="box">
  <div class="logo"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#04120d" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/></svg></div>
  <h2>QUASAR <span>ADMIN</span></h2>
  <div class="sub">Đăng nhập để quản lý key</div>
  <form method="POST" autocomplete="on">
    <label for="u">Tài khoản</label>
    <input id="u" type="text" name="username" placeholder="Nhập tài khoản" autocomplete="username" required autofocus>
    <label for="p">Mật khẩu</label>
    <div class="field">
      <input id="p" type="password" name="password" placeholder="Nhập mật khẩu" autocomplete="current-password" required style="padding-right:64px">
      <button type="button" class="eye" id="eye">Hiện</button>
    </div>
    <button class="go" type="submit">Đăng nhập</button>
  </form>
  {% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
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
:root{--bg:#0b0f14;--surface:#121821;--surface2:#171e29;--border:#243042;--text:#e6edf3;--muted:#8b98a9;--accent:#19e3b1;--blue:#3b82f6;--danger:#f0524f;--warn:#e0a030;--ok:#3fb950;--mono:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.45}
.wrap{max-width:1240px;margin:0 auto;padding:0 20px 60px}
section{scroll-margin-top:84px;margin-top:22px}
/* top bar */
.topbar{position:sticky;top:0;z-index:30;background:rgba(11,15,20,.88);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.topbar .in{max-width:1240px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:20px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;letter-spacing:.1em;white-space:nowrap}
.brand i{width:30px;height:30px;border-radius:8px;background:var(--accent);display:grid;place-items:center}
.brand span{color:var(--accent)}
nav{display:flex;gap:4px;flex:1}
nav a{color:var(--muted);text-decoration:none;padding:7px 12px;border-radius:8px;font-weight:600;font-size:13px;transition:.15s}
nav a:hover{color:var(--text);background:var(--surface2)}
nav a.on{color:var(--accent);background:rgba(25,227,177,.1)}
.user{display:flex;align-items:center;gap:12px;color:var(--muted);font-size:13px;white-space:nowrap}
.user b{color:var(--text)}
.logout{color:#ff8a87;text-decoration:none;padding:6px 10px;border:1px solid rgba(240,82,79,.35);border-radius:8px;font-weight:600;font-size:12px}
.logout:hover{background:rgba(240,82,79,.12)}
/* cards */
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px}
.card h3{margin:0 0 14px;font-size:15px;display:flex;align-items:center;gap:8px}
.card h3 small{color:var(--muted);font-weight:500;font-size:12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:22px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:14px 16px;cursor:pointer;transition:.15s;text-align:left;color:inherit;font:inherit}
.stat:hover{border-color:#34445c;transform:translateY(-1px)}
.stat .n{font-size:28px;font-weight:800;line-height:1.1}
.stat .l{color:var(--muted);font-size:12px;margin-top:4px}
.stat.s-ok .n{color:var(--ok)}.stat.s-exp .n{color:var(--warn)}.stat.s-lock .n{color:var(--danger)}.stat.s-all .n{color:var(--accent)}
/* form */
.form{display:grid;grid-template-columns:1fr 1.5fr 1.6fr 100px auto;gap:12px;align-items:end}
.f label{display:block;color:var(--muted);font-size:12px;margin-bottom:6px;font-weight:600}
select,input,button{font:inherit;font-size:13px}
select,input[type=text],input[type=number],input[type=search]{width:100%;padding:9px 11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:9px;outline:none;transition:border-color .15s,box-shadow .15s}
select:focus,input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(25,227,177,.14)}
button{cursor:pointer;border:1px solid var(--border);background:var(--surface2);color:var(--text);padding:8px 13px;border-radius:9px;font-weight:600;transition:filter .15s,background .15s}
button:hover{filter:brightness(1.15)}
button:disabled{opacity:.5;cursor:wait}
.btn-green{background:var(--accent);border-color:var(--accent);color:#04120d;padding:9px 18px}
.btn-blue{background:var(--blue);border-color:var(--blue);color:#fff}
.btn-red{background:rgba(240,82,79,.14);border-color:rgba(240,82,79,.5);color:#ff8a87}
.btn-warn{background:rgba(224,160,48,.14);border-color:rgba(224,160,48,.5);color:#f0b84a}
.ghost{background:transparent}
/* result */
.result{display:none;margin-top:16px;border:1px solid rgba(25,227,177,.4);background:rgba(25,227,177,.06);border-radius:12px;padding:14px}
.result.show{display:block;animation:pop .25s ease}
.result .hd{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.result .hd b{color:var(--accent)}
.result .btns{display:flex;gap:8px}
.rlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:8px;max-height:260px;overflow:auto}
.ritem{display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--bg);border:1px solid var(--border);border-radius:9px;padding:7px 8px 7px 12px}
@keyframes pop{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
/* toolbar + search */
.toolbar{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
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
.hw{font-size:11px;color:var(--muted);line-height:1.6;font-family:var(--mono)}
.acts{display:flex;gap:5px;flex-wrap:wrap;align-items:center}
.acts select{width:auto;padding:5px 6px;font-size:12px}
.acts button{padding:5px 9px;font-size:12px}
.empty{text-align:center;color:var(--muted);padding:34px 10px}
/* toast */
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:60}
.toast{background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:10px 14px;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.5);animation:pop .2s ease}
.toast.err{border-left-color:var(--danger)}
.pwform{display:grid;grid-template-columns:1fr 1fr 1fr auto;gap:12px;align-items:end}
.hint{color:var(--muted);font-size:12px;margin-top:10px}
@media(max-width:980px){.pwform{grid-template-columns:1fr 1fr}.form{grid-template-columns:1fr 1fr}.form .f.wide{grid-column:1/-1}nav{display:none}.user span{display:none}}
@media(max-width:760px){
 .pwform{grid-template-columns:1fr}
 .wrap{padding:0 12px 50px}.topbar .in{padding:10px 12px}
 .form{grid-template-columns:1fr}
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
    </div>
  </section>

  <section id="create" class="card">
    <h3>Tạo key mới <small>Chọn gói, chế độ rồi bấm Tạo key</small></h3>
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
      <div class="f"><label for="note">Ghi chú</label>
        <input id="note" type="text" maxlength="120" placeholder="Tên khách / mã đơn..."></div>
      <div class="f"><label for="count">Số lượng</label>
        <input id="count" type="number" min="1" max="50" value="1"></div>
      <button class="btn-green" id="btn-create">+ Tạo key</button>
    </div>
    <div class="result" id="result">
      <div class="hd"><span><b id="r-n">0</b> key vừa tạo</span>
        <div class="btns"><button class="btn-blue" id="r-copyall">Sao chép tất cả</button><button class="ghost" id="r-close">Đóng</button></div></div>
      <div class="rlist" id="r-list"></div>
    </div>
  </section>

  <section id="keys" class="card">
    <h3>Danh sách key <small id="sub-count"></small></h3>
    <div class="toolbar">
      <div class="search" id="search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <input id="q" type="search" placeholder="Tìm theo key, ghi chú, HWID..." autocomplete="off" spellcheck="false">
        <button class="x" id="q-clear" title="Xóa tìm kiếm" type="button">✕</button>
        <div class="sugg" id="sugg"></div>
      </div>
      <div class="seg" id="seg">
        <button data-f="all" class="on">Tất cả</button>
        <button data-f="active">Hoạt động</button>
        <button data-f="expired">Hết hạn</button>
        <button data-f="locked">Đã khóa</button>
      </div>
      <span class="count" id="count-info"></span>
    </div>
    <div class="tw">
      <table>
        <thead><tr>
          <th>Key</th><th>Gói</th><th>Chế độ</th><th>Trạng thái</th><th>Hết hạn</th><th>HWID / Session</th><th>Ghi chú</th><th>Thao tác</th>
        </tr></thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </section>

  <section id="account" class="card">
    <h3>Đổi mật khẩu admin <small>Tài khoản: {{ admin_user }}</small></h3>
    <div class="pwform">
      <div class="f"><label for="pw-old">Mật khẩu hiện tại</label><input id="pw-old" type="password" autocomplete="current-password"></div>
      <div class="f"><label for="pw-new">Mật khẩu mới</label><input id="pw-new" type="password" autocomplete="new-password" placeholder="Tối thiểu 8 ký tự"></div>
      <div class="f"><label for="pw-new2">Nhập lại mật khẩu mới</label><input id="pw-new2" type="password" autocomplete="new-password"></div>
      <button class="btn-green" id="btn-pw">Đổi mật khẩu</button>
    </div>
    <div class="hint"><label><input type="checkbox" id="pw-show" style="width:auto;margin-right:6px">Hiện mật khẩu</label></div>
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
function statusOf(k,now){
  if(k.locked)return "locked";
  if(k.expires_at!==null&&k.expires_at!==undefined&&now>=k.expires_at)return "expired";
  return "active";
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
    var r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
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
  var hay=fold([k.key,k.note,k.bound_hwid,k.active_hwid].join(" "));
  return terms.every(function(t){return hay.indexOf(t)>=0;});
}
function render(){
  var now=Date.now()/1000,cnt={all:KEYS.length,active:0,expired:0,locked:0};
  KEYS.forEach(function(k){cnt[statusOf(k,now)]++;});
  ["all","active","expired","locked"].forEach(function(s){$("st-"+s).textContent=cnt[s];});
  $("sub-count").textContent="("+KEYS.length+" key)";
  var terms=fold(query).split(/\s+/).filter(Boolean);
  var list=KEYS.filter(function(k){return (filter==="all"||statusOf(k,now)===filter)&&matches(k,terms);});
  $("count-info").textContent="Hiển thị "+list.length+" / "+KEYS.length+" key";
  var tb=$("tbody");
  if(!list.length){
    tb.innerHTML='<tr><td colspan="8" class="empty">'+(KEYS.length?"Không có key nào khớp bộ lọc.":"Chưa có key nào. Hãy tạo key mới ở phía trên.")+"</td></tr>";
    return;
  }
  tb.innerHTML=list.map(function(k){
    var st=statusOf(k,now),kk=esc(k.key);
    var badge=st==="locked"?'<span class="badge b-lock">Đã khóa</span>':st==="expired"?'<span class="badge b-exp">Hết hạn</span>':'<span class="badge b-ok">Hoạt động</span>';
    var ext=extChoice[k.key]||"24h";
    var opts=[["24h","+24H"],["7d","+7D"],["30d","+1M"],["perm","Vĩnh viễn"]].map(function(o){
      return '<option value="'+o[0]+'"'+(o[0]===ext?" selected":"")+">"+o[1]+"</option>";
    }).join("");
    return '<tr'+(fresh[k.key]?' class="fresh"':"")+'>'+
      '<td data-label="Key"><div class="keycell"><code class="key">'+highlight(k.key,query)+'</code><button class="icon-btn" data-act="copy" data-key="'+kk+'" title="Sao chép key">'+COPY_SVG+'</button></div></td>'+
      '<td data-label="Gói">'+esc(DUR_TEXT[k.duration_type]||k.duration_type)+'</td>'+
      '<td data-label="Chế độ">'+esc(MODE_TEXT[k.mode]||k.mode)+'</td>'+
      '<td data-label="Trạng thái">'+badge+'</td>'+
      '<td data-label="Hết hạn"><div>'+esc(fmtDate(k.expires_at))+'</div><div class="sub">'+esc(remainText(k.expires_at,now))+'</div></td>'+
      '<td data-label="HWID"><div class="hw">HWID: '+highlight(k.bound_hwid||"Chưa gắn",query)+'<br>Active: '+esc(k.active_hwid||"-")+'<br>Session: '+esc(k.active_session?k.active_session.slice(0,8)+"...":"-")+'</div></td>'+
      '<td data-label="Ghi chú">'+highlight(k.note||"",query)+'</td>'+
      '<td data-label="Thao tác"><div class="acts">'+
        '<select data-ext="'+kk+'">'+opts+'</select>'+
        '<button class="btn-blue" data-act="extend" data-key="'+kk+'">Gia hạn</button>'+
        '<button class="btn-warn" data-act="lock" data-key="'+kk+'">'+(k.locked?"Mở khóa":"Khóa")+'</button>'+
        '<button class="btn-red" data-act="reset" data-key="'+kk+'">Reset HWID</button>'+
        '<button class="btn-red" data-act="del" data-key="'+kk+'">Xóa</button>'+
      '</div></td></tr>';
  }).join("");
  fresh={};
}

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
  var res=await api("/api/admin/create",{duration:$("dur").value,mode:$("mode").value,note:$("note").value.trim(),count:n});
  btn.disabled=false;
  if(!res||!res.ok)return;
  lastCreated=res.created||[];
  lastCreated.forEach(function(k){fresh[k]=1;});
  showResult();
  toast("Đã tạo "+lastCreated.length+" key");
  loadKeys();
}
function showResult(){
  $("r-n").textContent=lastCreated.length;
  $("r-list").innerHTML=lastCreated.map(function(k){
    return '<div class="ritem"><code class="key">'+esc(k)+'</code><button class="btn-blue" data-copy="'+esc(k)+'">Sao chép</button></div>';
  }).join("");
  $("result").classList.add("show");
}
$("btn-create").addEventListener("click",createKeys);
$("note").addEventListener("keydown",function(e){if(e.key==="Enter")createKeys();});
$("r-list").addEventListener("click",function(e){var b=e.target.closest("button[data-copy]");if(b)doCopy(b.getAttribute("data-copy"),"key");});
$("r-copyall").addEventListener("click",function(){doCopy(lastCreated.join("\n"),lastCreated.length+" key");});
$("r-close").addEventListener("click",function(){$("result").classList.remove("show");});

/* ---------- filter ---------- */
function setFilter(f){
  filter=f;
  Array.prototype.forEach.call($("seg").children,function(b){b.classList.toggle("on",b.getAttribute("data-f")===f);});
  render();
}
$("seg").addEventListener("click",function(e){var b=e.target.closest("button[data-f]");if(b)setFilter(b.getAttribute("data-f"));});
Array.prototype.forEach.call(document.querySelectorAll(".stat"),function(s){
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
    [["Key",k.key,true],["Ghi chú",k.note,false],["HWID",k.bound_hwid,true]].forEach(function(f){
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

/* ---------- đổi mật khẩu ---------- */
$("pw-show").addEventListener("change",function(){
  var t=this.checked?"text":"password";
  ["pw-old","pw-new","pw-new2"].forEach(function(id){$(id).type=t;});
});
async function changePw(){
  var o=$("pw-old").value,n=$("pw-new").value,n2=$("pw-new2").value;
  if(!o||!n){toast("Hãy nhập đầy đủ các ô mật khẩu",true);return;}
  if(n.length<8){toast("Mật khẩu mới tối thiểu 8 ký tự",true);return;}
  if(n!==n2){toast("Mật khẩu nhập lại không khớp",true);return;}
  var btn=$("btn-pw");btn.disabled=true;
  var res=await api("/api/admin/change_password",{old_password:o,new_password:n});
  btn.disabled=false;
  if(res&&res.ok){["pw-old","pw-new","pw-new2"].forEach(function(id){$(id).value="";});toast("Đã đổi mật khẩu thành công");}
}
$("btn-pw").addEventListener("click",changePw);
["pw-old","pw-new","pw-new2"].forEach(function(id){$(id).addEventListener("keydown",function(e){if(e.key==="Enter")changePw();});});

loadKeys();
setInterval(function(){
  var a=document.activeElement;
  if(a&&a.tagName==="SELECT"&&a.closest("#tbody"))return;
  loadKeys();
},5000);
})();
</script>
</body>
</html>
"""

REMOTE_HTML = """<!DOCTYPE html><html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>QUASAR REMOTE - {{ sid }}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#111;color:#0fc;font-family:monospace;padding:10px}
h1{color:#0ff;font-size:18px;text-align:center;margin-bottom:4px}
.sub{color:#888;font-size:10px;text-align:center;margin-bottom:10px}
h2{color:#0fc;font-size:13px;margin:12px 0 6px;border-bottom:1px solid #0fc;padding-bottom:2px}
.row{display:flex;align-items:center;justify-content:space-between;background:#1a1a1a;padding:6px;margin:3px 0;border-radius:4px}
.lbl{font-size:11px;flex:1;color:#ccc}
.badge{background:#083;color:#0ff;padding:2px 6px;border-radius:3px;font-size:11px;font-weight:bold;margin-right:6px}
input[type=number]{width:70px;background:#222;color:#0ff;border:1px solid #333;padding:4px;font-size:11px;text-align:center;border-radius:3px}
select{width:140px;background:#222;color:#0ff;border:1px solid #0fc;padding:5px;font-size:11px;border-radius:3px}
button{background:#333;color:#0fc;border:1px solid #0fc;padding:4px 10px;font-size:11px;border-radius:3px;font-family:monospace;cursor:pointer}
button.on{background:#0a4;color:#fff;border-color:#0a4}
button.off{background:#a22;color:#fff;border-color:#a22}
.key-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:4px;margin-top:6px}
.key-btn{background:#1c1c1c;color:#ccc;border:1px solid #333;padding:6px 4px;font-size:10px;border-radius:3px;text-align:center}
.key-btn.active{background:#009977;color:#fff;border-color:#0ff;font-weight:bold}
</style></head><body>
<h1>QUASAR REMOTE</h1>
<div class="sub">Session: {{ sid }}</div>
<div id="c"></div>
<script>
const SID={{ sid | tojson }};
const TOK={{ tok | tojson }};
const qBase='sid='+encodeURIComponent(SID)+'&tok='+encodeURIComponent(TOK);
const sections=[
{t:'CHỨC NĂNG TỔNG',items:[{k:'master_enable',l:'Công tắc tổng',ty:'bool'}]},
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
{k:'aim_only_when_firing',l:'Aim',ty:'bool'},
{k:'fast_aim_when_firing',l:'Fast aim',ty:'bool'},
{k:'y_axis_lock_enable',l:'Khóa Y',ty:'bool'},
{k:'stable_y_enable',l:'Ổn định Y',ty:'bool'},
{k:'anti_jitter_enable',l:'Chống giật',ty:'bool'},
{k:'hard_sticky_enable',l:'Bám chặt',ty:'bool'},
{k:'osks_enable',l:'OSKS',ty:'bool'},
{k:'noricoi_enable',l:'Noricoi',ty:'bool'}
]}
];
const c=document.getElementById('c');
let cfg={}, aimSelectEl=null, aimBadgeEl=null, aimGridBtns={};
function applyAimKeyUI(vk,name){
  cfg.aim_key_custom_vk=vk; cfg.aim_key_custom_name=name; cfg.aim_key_mode='Tùy chỉnh';
  if(aimSelectEl)aimSelectEl.value=String(vk);
  if(aimBadgeEl)aimBadgeEl.textContent=name+' ('+vk+')';
  Object.keys(aimGridBtns).forEach(k=>{
    if(parseInt(k,10)===parseInt(vk,10))aimGridBtns[k].classList.add('active');
    else aimGridBtns[k].classList.remove('active');
  });
}
function setAimKey(vk){
  fetch('/api/remote/set?'+qBase+'&key=aim_key_custom_vk&val='+encodeURIComponent(parseInt(vk,10)))
    .then(r=>r.ok?r.json():null).then(d=>{if(d&&d.ok&&d.config)applyAimKeyUI(d.config.aim_key_custom_vk,d.config.aim_key_custom_name);});
}
function setVal(k,v){
  fetch('/api/remote/set?'+qBase+'&key='+encodeURIComponent(k)+'&val='+encodeURIComponent(v))
    .then(r=>{if(r.ok)cfg[k]=v;});
}
function build(){
  c.innerHTML=''; aimGridBtns={};
  sections.forEach(sec=>{
    const h=document.createElement('h2'); h.textContent=sec.t; c.appendChild(h);
    if(sec.ty==='aim_key'){
      const row=document.createElement('div');row.className='row';
      const l=document.createElement('span');l.className='lbl';l.textContent='Phím aim hiện tại';
      const badge=document.createElement('span');badge.className='badge';
      const curVk=parseInt(cfg.aim_key_custom_vk||6,10);
      const curName=cfg.aim_key_custom_name||'Chuột Phụ 2';
      badge.textContent=curName+' ('+curVk+')'; aimBadgeEl=badge;
      const sel=document.createElement('select');
      (cfg.aim_keys_all||[]).forEach(item=>{
        const opt=document.createElement('option'); opt.value=String(item.vk);
        opt.textContent=item.name+' ['+item.hex+']';
        if(parseInt(item.vk,10)===curVk)opt.selected=true;
        sel.appendChild(opt);
      });
      sel.onchange=()=>setAimKey(sel.value); aimSelectEl=sel;
      row.appendChild(l);row.appendChild(badge);row.appendChild(sel); c.appendChild(row);
      const grid=document.createElement('div');grid.className='key-grid';
      (cfg.aim_keys_all||[]).forEach(item=>{
        const kb=document.createElement('button');
        kb.className='key-btn'+(parseInt(item.vk,10)===curVk?' active':'');
        kb.textContent=item.name; kb.onclick=()=>setAimKey(item.vk);
        grid.appendChild(kb); aimGridBtns[item.vk]=kb;
      });
      c.appendChild(grid); return;
    }
    if(sec.ty==='sel'){
      const row=document.createElement('div');row.className='row';
      const l=document.createElement('span');l.className='lbl';l.textContent='Vị trí';
      const s=document.createElement('select');
      sec.o.forEach(opt=>{
        const o=document.createElement('option');o.value=opt;o.textContent=opt;
        if(cfg[sec.k]===opt)o.selected=true; s.appendChild(o);
      });
      s.onchange=()=>setVal(sec.k,s.value); row.appendChild(l);row.appendChild(s);c.appendChild(row); return;
    }
    sec.items.forEach(it=>{
      const row=document.createElement('div');row.className='row';
      const l=document.createElement('span');l.className='lbl';l.textContent=it.l; row.appendChild(l);
      if(it.ty==='num'){
        const inp=document.createElement('input'); inp.type='number'; inp.min=it.min; inp.max=it.max; inp.step=it.st; inp.value=cfg[it.k];
        inp.onchange=()=>{
          let v=parseFloat(inp.value); v=Math.max(it.min,Math.min(it.max,v)); inp.value=v; setVal(it.k,v);
        };
        row.appendChild(inp);
      } else if(it.ty==='bool'){
        const b=document.createElement('button'); const isOn=!!cfg[it.k];
        b.textContent=isOn?'BẬT':'TẮT'; b.className=isOn?'on':'off';
        b.onclick=()=>{const nv=!cfg[it.k]; setVal(it.k,nv); b.textContent=nv?'BẬT':'TẮT'; b.className=nv?'on':'off';};
        row.appendChild(b);
      }
      c.appendChild(row);
    });
  });
}
function pollSync(){
  fetch('/api/remote/get?'+qBase).then(r=>r.ok?r.json():null).then(d=>{
    if(!d||!d.ok||!d.config)return;
    const oldVk=parseInt(cfg.aim_key_custom_vk||0,10);
    const newVk=parseInt(d.config.aim_key_custom_vk||0,10);
    cfg=d.config;
    if(oldVk!==newVk)applyAimKeyUI(newVk,d.config.aim_key_custom_name||'Chuột Phụ 2');
  }).catch(()=>{});
}
fetch('/api/remote/get?'+qBase).then(r=>{if(!r.ok)throw new Error('403');return r.json();})
  .then(d=>{if(!d.ok||!d.config)throw new Error('403');cfg=d.config;build();setInterval(pollSync,700);})
  .catch(()=>{c.innerHTML='<div class="row"><span class="lbl">QR không hợp lệ.</span></div>';});
</script>
</body></html>"""

def is_admin():
    return session.get("admin_logged_in") is True

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if u == ADMIN_USER and verify_admin_password(p):
            session["admin_logged_in"] = True
            return redirect(url_for("admin_panel"))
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
    note = str(body.get("note", ""))[:120]
    count = max(1, min(50, int(body.get("count", 1))))

    now = time.time()
    sec = DURATION_MAP[dur]
    exp = None if sec is None else (now + sec)

    db = load_db()
    created = []
    for _ in range(count):
        code = generate_key_code()
        while code in db["keys"]:
            code = generate_key_code()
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
            "note": note,
        }
        created.append(code)
    save_db(db)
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

    db = load_db()
    item = db["keys"].get(key)
    if not item:
        return jsonify({"ok": False, "msg": "Không tìm thấy key"}), 404

    now = time.time()
    sec = DURATION_MAP[dur]
    if sec is None:
        item["duration_type"] = "perm"
        item["expires_at"] = None
    else:
        base = item["expires_at"] if (item["expires_at"] and item["expires_at"] > now) else now
        item["expires_at"] = base + sec
        item["duration_type"] = dur

    save_db(db)
    return jsonify({"ok": True})

@app.route("/api/admin/toggle_lock", methods=["POST"])
def api_admin_toggle_lock():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()
    db = load_db()
    item = db["keys"].get(key)
    if not item:
        return jsonify({"ok": False}), 404
    item["locked"] = not bool(item.get("locked", False))
    save_db(db)
    return jsonify({"ok": True, "locked": item["locked"]})

@app.route("/api/admin/reset_bind", methods=["POST"])
def api_admin_reset_bind():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()
    db = load_db()
    item = db["keys"].get(key)
    if not item:
        return jsonify({"ok": False}), 404
    item["bound_hwid"] = None
    item["active_hwid"] = None
    item["active_session"] = None
    save_db(db)
    return jsonify({"ok": True})

@app.route("/api/admin/delete", methods=["POST"])
def api_admin_delete():
    if not is_admin():
        return jsonify({"ok": False}), 401
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip()
    db = load_db()
    if key in db["keys"]:
        del db["keys"][key]
        save_db(db)
    return jsonify({"ok": True})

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
    db = load_db()
    item = db["keys"].get(key)
    ok, msg = _check_key_validity(item, now)
    if not ok:
        return jsonify({"ok": False, "msg": msg})

    mode = item.get("mode", "single_hwid")
    if mode == "single_hwid":
        bound = item.get("bound_hwid")
        if bound and bound != hwid:
            return jsonify({"ok": False, "msg": "Key đã khóa cứng cho thiết bị khác."})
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

    save_db(db)

    exp = item.get("expires_at")
    rem = None if exp is None else max(0.0, float(exp) - now)
    return jsonify({
        "ok": True,
        "msg": "Xác thực thành công.",
        "session_token": new_session,
        "expires_at": exp,
        "remaining_seconds": rem,
        "mode": mode,
        "remote_sid": sid,
        "remote_tok": tok,
        "config": db["remotes"][sid]["config"],
    })

@app.route("/api/heartbeat", methods=["POST"])
def api_heartbeat():
    body = request.get_json(force=True, silent=True) or {}
    key = str(body.get("key", "")).strip().upper()
    hwid = str(body.get("hwid", "")).strip()
    sess = str(body.get("session_token", "")).strip()

    now = time.time()
    db = load_db()
    item = db["keys"].get(key)
    ok, msg = _check_key_validity(item, now)
    if not ok:
        return jsonify({"ok": False, "msg": msg})

    mode = item.get("mode", "single_hwid")
    if mode == "single_hwid":
        if item.get("bound_hwid") and item.get("bound_hwid") != hwid:
            return jsonify({"ok": False, "msg": "Sai thiết bị HWID."})
    else:
        if item.get("active_session") and item.get("active_session") != sess:
            return jsonify({"ok": False, "kicked": True, "msg": "Tài khoản đã đăng nhập trên thiết bị khác."})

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

    save_db(db)

    exp = item.get("expires_at")
    rem = None if exp is None else max(0.0, float(exp) - now)
    return jsonify({
        "ok": True,
        "expires_at": exp,
        "remaining_seconds": rem,
        "config": remote_cfg_out,
    })

@app.route("/remote")
def remote_page():
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    db = load_db()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return "<h3>QR không hợp lệ.</h3>", 403
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    if not ok:
        return "<h3>Key đã hết hạn hoặc bị khóa.</h3>", 403
    return render_template_string(REMOTE_HTML, sid=sid, tok=tok)

@app.route("/api/remote/get")
def api_remote_get():
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    db = load_db()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return jsonify({"ok": False}), 403
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    if not ok:
        return jsonify({"ok": False}), 403
    return jsonify({"ok": True, "config": rem.get("config", DEFAULT_REMOTE_CFG)})

@app.route("/api/remote/set")
def api_remote_set():
    sid = request.args.get("sid", "").strip()
    tok = request.args.get("tok", "").strip()
    key_param = request.args.get("key", "").strip()
    val_str = request.args.get("val", "")
    db = load_db()
    rem = db["remotes"].get(sid)
    if not rem or rem.get("tok") != tok:
        return jsonify({"ok": False}), 403
    key_item = db["keys"].get(rem.get("key", ""))
    ok, _ = _check_key_validity(key_item, time.time())
    if not ok:
        return jsonify({"ok": False}), 403

    cfg = rem.setdefault("config", DEFAULT_REMOTE_CFG.copy())
    if key_param in cfg:
        cfg[key_param] = _coerce_val(cfg[key_param], val_str)
        rem["updated_at"] = time.time()
        save_db(db)
    return jsonify({"ok": True, "config": cfg})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
```[cite: 3, 4]
