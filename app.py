import base64
from datetime import datetime, timezone
import json
import os
import random
import sqlite3
import time
from flask import Flask, jsonify, make_response, render_template_string, request, session
from werkzeug.security import generate_password_hash, check_password_hash
import requests

app = Flask(__name__)
app.json.ensure_ascii = False
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "kandi.db"))

KEY_PATH = os.path.join(BASE_DIR, "serviceAccountKey.json")

_token_cache = {"token": None, "exp": 0, "project_id": None}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")
from recharge_handler import recharge_bp
app.register_blueprint(recharge_bp)

from payments_handler import payments_bp
app.register_blueprint(payments_bp)


def _load_service_account():
    raw_env = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
    if raw_env:
        try:
            return json.loads(raw_env)
        except Exception:
            try:
                decoded = base64.b64decode(raw_env).decode("utf-8")
                return json.loads(decoded)
            except Exception as e:
                print("Env service account parse notice:", e)
    if os.path.exists(KEY_PATH):
        try:
            with open(KEY_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print("File service account read notice:", e)
    return None


def _get_firestore_auth():
    sa = _load_service_account()
    if not sa:
        return None, None
    try:
        project_id = sa.get("project_id")
        client_email = sa.get("client_email")
        private_key = sa.get("private_key")
        if not project_id or not client_email or not private_key:
            return None, None

        now = int(time.time())
        if _token_cache["token"] and now < _token_cache["exp"] - 60:
            return project_id, _token_cache["token"]

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
        payload = _b64url(
            json.dumps({
                "iss": client_email,
                "scope": "https://www.googleapis.com/auth/datastore",
                "aud": "https://oauth2.googleapis.com/token",
                "iat": now,
                "exp": now + 3600,
            }).encode("utf-8")
        )
        signing_input = f"{header}.{payload}".encode("utf-8")
        key_obj = serialization.load_pem_private_key(private_key.encode("utf-8"), password=None)
        signature = _b64url(key_obj.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))
        jwt_assertion = f"{header}.{payload}.{signature}"

        r = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": jwt_assertion,
            },
            timeout=10,
        )
        if r.status_code == 200:
            tok = r.json().get("access_token")
            _token_cache["token"] = tok
            _token_cache["exp"] = now + int(r.json().get("expires_in", 3600))
            _token_cache["project_id"] = project_id
            return project_id, tok
    except Exception as e:
        print("Firestore auth notice:", e)
    return None, None


def _to_fs_value(v):
    if isinstance(v, bool):
        return {"booleanValue": v}
    if isinstance(v, int):
        return {"integerValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if v is None:
        return {"nullValue": None}
    return {"stringValue": str(v)}


def _from_fs_fields(fields: dict) -> dict:
    out = {}
    for k, val in (fields or {}).items():
        if "stringValue" in val:
            out[k] = val["stringValue"]
        elif "integerValue" in val:
            out[k] = int(val["integerValue"])
        elif "doubleValue" in val:
            out[k] = float(val["doubleValue"])
        elif "booleanValue" in val:
            out[k] = bool(val["booleanValue"])
        elif "nullValue" in val:
            out[k] = None
    return out


def fetch_all_firestore_users():
    project_id, token = _get_firestore_auth()
    if not project_id or not token:
        return None
    try:
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/users"
        r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
        if r.status_code == 200:
            docs = r.json().get("documents", [])
            return [_from_fs_fields(d.get("fields", {})) for d in docs]
    except Exception as e:
        print("Firestore fetch users notice:", e)
    return None


def sync_user(u: dict):
    project_id, token = _get_firestore_auth()
    if not project_id or not token:
        return
    try:
        doc_id = str(u["account_number"])
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/users/{doc_id}"
        fields = {k: _to_fs_value(v) for k, v in u.items()}
        requests.patch(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={"fields": fields},
            timeout=10,
        )
    except Exception as e:
        print("Firestore user sync notice:", e)


def sync_tx(tx: dict):
    project_id, token = _get_firestore_auth()
    if not project_id or not token:
        return
    try:
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/transactions"
        fields = {k: _to_fs_value(v) for k, v in tx.items()}
        requests.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={"fields": fields},
            timeout=10,
        )
    except Exception as e:
        print("Firestore tx sync notice:", e)


def get_db():
    db_dir = os.path.dirname(DB_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_number TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                pin TEXT NOT NULL DEFAULT '1234',
                status TEXT NOT NULL DEFAULT 'pending',
                balance REAL NOT NULL DEFAULT 0.0,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_number TEXT NOT NULL,
                provider TEXT NOT NULL,
                service_type TEXT NOT NULL,
                target TEXT NOT NULL,
                package_or_bill TEXT NOT NULL DEFAULT '',
                amount REAL NOT NULL,
                balance_before REAL NOT NULL DEFAULT 0.0,
                balance_after REAL NOT NULL DEFAULT 0.0,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS wifi_networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS wifi_cards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_name TEXT NOT NULL,
                tier_label TEXT NOT NULL,
                price REAL NOT NULL,
                card_code TEXT NOT NULL,
                is_sold INTEGER NOT NULL DEFAULT 0,
                bought_by TEXT DEFAULT ''
            )
        """)
        if not conn.execute("SELECT id FROM users WHERE account_number = ?", ("27862",)).fetchone():
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            u_init = {
                "account_number": "27862",
                "name": "رهيب",
                "phone": "738659127",
                "pin": "1234",
                "status": "approved",
                "balance": 50000.0,
                "created_at": now,
            }
            conn.execute(
                "INSERT INTO users (account_number, name, phone, pin, status, balance, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (u_init["account_number"], u_init["name"], u_init["phone"], u_init["pin"], u_init["status"], u_init["balance"], u_init["created_at"]),
            )
            sync_user(u_init)

        fs_users = fetch_all_firestore_users()
        if fs_users:
            for fu in fs_users:
                acc = str(fu.get("account_number", "")).strip()
                if not acc:
                    continue
                exists = conn.execute("SELECT id FROM users WHERE account_number = ?", (acc,)).fetchone()
                if exists:
                    conn.execute(
                        "UPDATE users SET name = ?, phone = ?, pin = ?, status = ?, balance = ? WHERE account_number = ?",
                        (
                            fu.get("name", ""),
                            fu.get("phone", ""),
                            str(fu.get("pin", "1234")),
                            fu.get("status", "pending"),
                            float(fu.get("balance", 0.0) or 0.0),
                            acc,
                        ),
                    )
                else:
                    conn.execute(
                        "INSERT INTO users (account_number, name, phone, pin, status, balance, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            acc,
                            fu.get("name", ""),
                            fu.get("phone", ""),
                            str(fu.get("pin", "1234")),
                            fu.get("status", "pending"),
                            float(fu.get("balance", 0.0) or 0.0),
                            fu.get("created_at", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
                        ),
                    )

        if not conn.execute("SELECT id FROM wifi_networks").fetchone():
            conn.execute("INSERT OR IGNORE INTO wifi_networks (name) VALUES (?)", ("شبكة الكندي WiFi",))
            for net, lbl, pr, cd in [
                ("شبكة الكندي WiFi", "كرت فئة 100", 100.0, "WF-1001"),
                ("شبكة الكندي WiFi", "كرت فئة 200", 200.0, "WF-2001"),
                ("شبكة الكندي WiFi", "كرت فئة 500", 500.0, "WF-5001"),
                ("شبكة الكندي WiFi", "كرت فئة 1000", 1000.0, "WF-10001"),
            ]:
                conn.execute(
                    "INSERT INTO wifi_cards (network_name, tier_label, price, card_code, is_sold) VALUES (?, ?, ?, ?, 0)",
                    (net, lbl, pr, cd),
                )
        conn.commit()


init_db()


@app.get("/manifest.json")
def manifest():
    data = {
        "name": "الكندي فون",
        "short_name": "الكندي فون",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#f3f4f6",
        "theme_color": "#b91c1c",
        "lang": "ar",
        "dir": "rtl",
    }
    resp = make_response(jsonify(data))
    resp.headers["Content-Type"] = "application/manifest+json; charset=utf-8"
    return resp


HTML_PAGE = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="theme-color" content="#b91c1c" />
  <link rel="manifest" href="/manifest.json" />
  <title>الكندي فون</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: Tahoma, Arial, sans-serif; background: #f3f4f6; margin: 0; padding: 0 0 78px 0; color: #111827; }
    body.no-nav { padding-bottom: 18px; }
    .login-wrap { padding: 14px; }
    .login-shell { max-width: 440px; margin: 6px auto; background: #fff; border-radius: 24px; padding: 18px; box-shadow: 0 8px 24px rgba(0,0,0,0.08); text-align: center; }
    .top-menu-row { display: flex; justify-content: flex-start; }
    .dots-btn { width: 40px; height: 40px; border-radius: 12px; border: 1px solid #e5e7eb; background: #fff; color: #374151; font-size: 20px; font-weight: bold; cursor: pointer; }
    .quick-pop { margin-top: 8px; padding: 10px; border-radius: 12px; background: #f9fafb; border: 1px solid #e5e7eb; font-size: 12px; color: #374151; text-align: right; line-height: 1.7; }
    .logo-circle { width: 96px; height: 96px; margin: 4px auto 14px auto; border-radius: 50%; background: linear-gradient(135deg, #991b1b, #dc2626); color: #fff; display: flex; flex-direction: column; align-items: center; justify-content: center; font-weight: bold; box-shadow: 0 8px 18px rgba(185, 28, 28, 0.25); }
    .input-box { position: relative; margin-top: 10px; }
    .field { width: 100%; padding: 12px 14px; border-radius: 14px; border: 1px solid #e5e7eb; background: #f9fafb; font-size: 14px; margin-top: 8px; }
    .input-box .field { margin-top: 0; }
    .eye-pass-btn { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); border: none; background: none; color: #4b5563; font-size: 12px; font-weight: bold; cursor: pointer; }
    .btn-login-grad { width: 100%; padding: 12px; margin-top: 14px; border-radius: 14px; border: none; background: linear-gradient(90deg, #5b46e6, #7c3aed); color: #fff; font-size: 15px; font-weight: bold; cursor: pointer; }
    .bio-row { display: flex; justify-content: center; gap: 18px; margin: 14px 0 6px 0; }
    .bio-circle { width: 48px; height: 48px; border-radius: 50%; border: none; font-size: 16px; font-weight: bold; cursor: pointer; }
    .bio-face { background: #fef3c7; color: #b45309; }
    .bio-finger { background: #d1fae5; color: #047857; }
    .sub-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
    .btn-outline { padding: 11px 8px; border-radius: 14px; border: 1px solid #e5e7eb; background: #fff; color: #374151; font-size: 13px; font-weight: bold; cursor: pointer; }
    .btn-red { width: 100%; padding: 11px; margin-top: 10px; border-radius: 12px; border: none; background: linear-gradient(90deg, #b91c1c, #dc2626); color: #fff; font-size: 14px; font-weight: bold; cursor: pointer; }
    .btn-soft { padding: 10px 8px; border-radius: 12px; border: 1px solid #fecaca; background: #fef2f2; color: #991b1b; font-size: 13px; font-weight: bold; cursor: pointer; }
    .dev-footer { margin-top: 16px; padding-top: 10px; font-size: 12px; color: #4b5563; line-height: 1.8; }
    .red-hero { background: linear-gradient(135deg, #991b1b, #c81e1e); color: #fff; padding: 16px 14px 40px 14px; border-bottom-left-radius: 26px; border-bottom-right-radius: 26px; }
    .hero-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .user-greet { display: flex; align-items: center; gap: 10px; }
    .avatar { width: 46px; height: 46px; border-radius: 50%; background: rgba(255,255,255,0.22); display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 16px; }
    .bal-card { margin-top: 14px; background: rgba(255,255,255,0.16); border-radius: 16px; padding: 12px 14px; display: flex; justify-content: space-between; align-items: center; }
    .eye-btn { background: rgba(255,255,255,0.22); color: #fff; border: none; border-radius: 8px; padding: 6px 10px; font-size: 12px; font-weight: bold; cursor: pointer; }
    .banner-box { margin-top: 12px; background: #fff; border-radius: 16px; padding: 10px 12px; color: #7f1d1d; font-size: 12px; font-weight: bold; display: flex; justify-content: space-between; align-items: center; }
    .sheet-body { padding: 0 12px; margin-top: -22px; }
    .card { background: #fff; border-radius: 16px; padding: 14px; margin-bottom: 12px; box-shadow: 0 3px 12px rgba(0,0,0,0.06); }
    .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
    .grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
    .tile-btn { background: #fff; border: 1px solid #f3f4f6; border-radius: 14px; padding: 12px 6px; font-size: 12px; font-weight: bold; color: #1f2937; cursor: pointer; display: flex; flex-direction: column; align-items: center; gap: 6px; }
    .tile-icon { width: 42px; height: 42px; border-radius: 50%; background: #fee2e2; color: #b91c1c; display: flex; align-items: center; justify-content: center; font-size: 15px; font-weight: bold; }
    .profile-banner { background: linear-gradient(120deg, #b91c1c, #65a30d); color: #fff; border-radius: 20px; padding: 18px 14px; text-align: center; }
    .profile-avatar { width: 74px; height: 74px; border-radius: 50%; background: #fff; color: #1d4ed8; margin: 0 auto 10px auto; display: flex; align-items: center; justify-content: center; font-size: 26px; font-weight: bold; }
    .acc-pill { display: inline-block; margin-top: 8px; padding: 5px 14px; border-radius: 999px; background: rgba(255,255,255,0.22); font-size: 13px; font-weight: bold; }
    .perm-row { display: flex; justify-content: space-between; align-items: center; padding: 10px 4px; border-bottom: 1px solid #f3f4f6; font-size: 13px; }
    .perm-badge { background: #dcfce7; color: #166534; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: bold; }
    .page-head { background: #b91c1c; color: #fff; padding: 12px 14px; display: flex; justify-content: space-between; align-items: center; font-weight: bold; font-size: 15px; }
    .back-btn { background: rgba(255,255,255,0.22); color: #fff; border: none; border-radius: 8px; padding: 6px 12px; font-size: 12px; font-weight: bold; cursor: pointer; }
    .mode-5 { display: grid; grid-template-columns: repeat(5, 1fr); gap: 5px; margin-top: 10px; }
    @media (max-width: 480px) { .mode-5 { grid-template-columns: repeat(3, 1fr); } }
    .pill { padding: 8px 4px; border-radius: 10px; border: 1px solid #e5e7eb; background: #f9fafb; color: #374151; font-size: 12px; font-weight: bold; cursor: pointer; }
    .pill.active { background: #b91c1c; color: #fff; border-color: #b91c1c; }
    .sub-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin-top: 10px; }
    .grid-fouri { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 10px; }
    .fouri-box { border: 1px solid #fecaca; background: #fef2f2; border-radius: 12px; padding: 8px 6px; text-align: center; cursor: pointer; }
    .fouri-box.selected { background: #b91c1c; color: #fff; border-color: #b91c1c; }
    .pkg-card { border: 1px solid #e5e7eb; background: #f9fafb; border-radius: 12px; padding: 10px; margin-top: 8px; cursor: pointer; }
    .pkg-card.selected { border-color: #b91c1c; background: #fef2f2; }
    .detected-bar { margin-top: 8px; padding: 8px 10px; border-radius: 10px; background: #fef2f2; color: #991b1b; font-size: 12px; font-weight: bold; }
    .ok-btn { background: #047857; color: #fff; border: none; border-radius: 8px; padding: 7px 11px; font-size: 12px; font-weight: bold; cursor: pointer; }
    .sec-btn { background: #374151; color: #fff; border: none; border-radius: 8px; padding: 7px 11px; font-size: 12px; font-weight: bold; cursor: pointer; }
    .msg { margin-top: 10px; padding: 10px; border-radius: 10px; background: #ecfdf5; color: #065f46; font-size: 13px; display: none; line-height: 1.6; text-align: right; }
    .msg.err { background: #fef2f2; color: #991b1b; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 11px; }
    th, td { border: 1px solid #e5e7eb; padding: 6px 4px; text-align: center; }
    th { background: #fee2e2; color: #7f1d1d; }
    .hidden { display: none; }
    .bottom-nav { position: fixed; bottom: 0; left: 0; right: 0; background: #fff; border-top: 1px solid #e5e7eb; display: grid; grid-template-columns: repeat(5, 1fr); padding: 6px 4px; z-index: 20; }
    .nav-item { background: none; border: none; padding: 6px 2px; font-size: 11px; font-weight: bold; color: #4b5563; cursor: pointer; border-radius: 8px; }
    .nav-item.active { background: #fee2e2; color: #b91c1c; }
  </style>
</head>
<body class="no-nav">
  <div id="sec-auth" class="login-wrap">
    <div class="login-shell">
      <div class="top-menu-row"><button class="dots-btn" onclick="toggleQuickMenu()">⋮</button></div>
      <div id="quickPop" class="quick-pop hidden">
        <div><strong>الكندي فون</strong> — سحابي 24 ساعة</div>
        <div>تواصل: 738659127 - 738388363</div>
      </div>
      <div class="logo-circle"><div>الكندي</div><div style="font-size:11px;">فون</div></div>
      <div id="auth-login-box">
        <div class="input-box"><input type="text" id="loginIdentifier" class="field" placeholder="اسم الدخول او رقم الهاتف" /></div>
        <div class="input-box">
          <input type="password" id="loginPassword" class="field" placeholder="كلمة المرور" />
          <button type="button" class="eye-pass-btn" onclick="togglePassVisibility()">إظهار</button>
        </div>
        <button class="btn-login-grad" onclick="doLogin()">دخول</button>
        <div class="bio-row">
          <button type="button" class="bio-circle bio-face" onclick="quickDemoFill()">☺</button>
          <button type="button" class="bio-circle bio-finger" onclick="doLogin()">❖</button>
        </div>
      </div>
      <div id="auth-signup-box" class="hidden">
        <input type="text" id="newAcc" class="field" placeholder="رقم الحساب / اسم الدخول (مثال: 27900)" />
        <input type="text" id="newName" class="field" placeholder="الاسم الكامل" />
        <input type="text" id="newPhone" class="field" placeholder="رقم الهاتف" />
        <input type="password" id="newPin" class="field" placeholder="كلمة المرور" />
        <button class="btn-red" onclick="doSignup()">إرسال طلب فتح حساب</button>
        <button class="btn-outline" style="width:100%; margin-top:8px;" onclick="showAuthMode('login')">العودة للدخول</button>
      </div>
      <div id="auth-recover-box" class="hidden">
        <input type="text" id="recPhone" class="field" placeholder="رقم الهاتف لاستعادة الحساب" />
        <button class="btn-red" onclick="doRecover()">استعادة الحساب</button>
        <button class="btn-outline" style="width:100%; margin-top:8px;" onclick="showAuthMode('login')">العودة للدخول</button>
      </div>
      <div class="sub-actions">
        <button class="btn-outline" onclick="showAuthMode('signup')">فتح حساب</button>
        <button class="btn-outline" onclick="showAuthMode('recover')">استعادة كلمة السر</button>
      </div>
      <div id="authMsg" class="msg"></div>
      <div class="dev-footer"><div><strong>خدمة العملاء: 738659127 - 738388363</strong></div><div>برمجة وتصميم: رهيب الكندي</div></div>
    </div>
  </div>

  <div id="sec-home" class="hidden">
    <div class="red-hero">
      <div class="hero-top">
        <div class="user-greet">
          <div class="avatar">ك</div>
          <div>
            <div style="font-size:17px; font-weight:bold;">أهلاً، <span id="heroName">...</span></div>
            <div style="font-size:12px; opacity:0.92;">رقم الحساب: <span id="heroAcc">...</span></div>
          </div>
        </div>
        <button class="eye-btn" onclick="logoutToAuth()">خروج</button>
      </div>
      <div class="bal-card">
        <div style="display:flex; align-items:center; gap:10px;">
          <button class="eye-btn" onclick="toggleBalance()">إظهار / إخفاء</button>
          <span style="font-size:13px;">الرصيد الحالي</span>
        </div>
        <div id="heroBalance" style="font-size:18px; font-weight:bold;">********</div>
      </div>
      <div class="banner-box">
        <span>الكندي فون — إدارة العملاء والخدمات</span>
        <button class="ok-btn" onclick="openPage('telecom')">الاتصالات اليمنية</button>
      </div>
    </div>
    <div class="sheet-body">
      <div class="card">
        <div class="grid-3">
          <button class="tile-btn" onclick="openPage('cabin')"><span class="tile-icon">س</span><span>كبينة السداد</span></button>
          <button class="tile-btn" onclick="openPage('wifi')"><span class="tile-icon">W</span><span>كبينة WIFI</span></button>
          <button class="tile-btn" onclick="openPage('admin')"><span class="tile-icon">+</span><span>غذي حسابك</span></button>
          <button class="tile-btn" onclick="openPage('reports')"><span class="tile-icon">ت</span><span>تقارير</span></button>
          <button class="tile-btn" onclick="openPage('admin')"><span class="tile-icon">ع</span><span>ادارة العملاء</span></button>
          <button class="tile-btn" onclick="openPage('telecom')"><span class="tile-icon">ي</span><span>الاتصالات اليمنية</span></button>
          <button class="tile-btn" onclick="openCustomSlot(1)"><span class="tile-icon">+</span><span id="slotLabel1">اختر</span></button>
          <button class="tile-btn" onclick="openCustomSlot(2)"><span class="tile-icon">+</span><span id="slotLabel2">اختر</span></button>
          <button class="tile-btn" onclick="openCustomSlot(3)"><span class="tile-icon">+</span><span id="slotLabel3">اختر</span></button>
        </div>
      </div>
    </div>
  </div>

  <div id="sec-cabin" class="hidden">
    <div class="page-head"><span>كبينة السداد</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <div style="display:flex; justify-content:space-between;">
          <span style="font-size:12px; color:#6b7280;">رصيدك الحالي:</span>
          <strong id="cabinBalance" style="color:#991b1b;">0 ريال</strong>
        </div>
        <input type="text" id="cabinPhone" class="field" placeholder="أدخل رقم الهاتف / البداية (73، 77، 78، 71/70)" oninput="detectCompanyFromPhone()" />
        <div id="companyDetected" class="detected-bar">الشركة: YOU (73) — باقات 73</div>
        <select id="cabinCompany" class="field" onchange="renderCabinPackages()">
          <option value="YOU_73">YOU (73)</option>
          <option value="YEMEN_MOBILE_77">يمن موبايل (77)</option>
          <option value="SABAFON_71">سبافون (71 / 70)</option>
          <option value="YEMEN_4G_78">يمن 4G (78)</option>
        </select>
        <div class="mode-5">
          <button class="pill" data-m="رصيد" onclick="setCabinMode(this)">رصيد</button>
          <button class="pill" data-m="فوري" onclick="setCabinMode(this)">فوري</button>
          <button class="pill active" data-m="باقات" onclick="setCabinMode(this)">باقات</button>
          <button class="pill" data-m="جملة" onclick="setCabinMode(this)">جملة</button>
          <button class="pill" data-m="فوترة" onclick="setCabinMode(this)">فوترة</button>
        </div>
        <div id="view-رصيد" class="hidden" style="margin-top:10px;">
          <input type="number" id="rasedAmount" class="field" placeholder="ادخل المبلغ" oninput="calcNetAfterTax()" />
          <input type="text" id="rasedNet" class="field" placeholder="صافي الرصيد بعد خصم الضريبة" readonly />
          <button class="btn-red" onclick="executeCabin('رصيد')">تسديد</button>
        </div>
        <div id="view-فوري" class="hidden" style="margin-top:10px;">
          <div class="grid-fouri" id="fouriGrid"></div>
          <input type="text" id="fouriPkg" class="field" placeholder="الفئة المختارة" readonly />
          <input type="number" id="fouriPrice" class="field" placeholder="السعر" readonly />
          <button class="btn-red" onclick="executeCabin('فوري')">تسديد فوري</button>
        </div>
        <div id="view-باقات" style="margin-top:10px;">
          <div class="sub-3">
            <button class="pill active" onclick="setSubTab(this, 'دفع مسبق')">دفع مسبق</button>
            <button class="pill" onclick="setSubTab(this, 'فوترة')">فوترة</button>
            <button class="pill" onclick="setSubTab(this, '4G-فورجي')">4G-فورجي</button>
          </div>
          <div id="packagesList"></div>
          <input type="text" id="selectedPkgName" class="field" placeholder="الباقة المختارة" />
          <input type="number" id="selectedPkgPrice" class="field" placeholder="سعر الباقة" />
          <button class="btn-red" onclick="executeCabin('باقات')">تسديد الباقة</button>
        </div>
        <div id="view-جملة" class="hidden" style="margin-top:10px;">
          <input type="number" id="jomlaQty" class="field" placeholder="ادخل الكمية" />
          <button class="btn-red" onclick="executeCabin('جملة')">تسديد</button>
        </div>
        <div id="view-فوترة" class="hidden" style="margin-top:10px;">
          <input type="number" id="fatoraQty" class="field" placeholder="ادخل الكمية / قيمة الفاتورة" />
          <div class="sub-actions">
            <button class="btn-soft" onclick="queryBill()">استعلام</button>
            <button class="btn-red" style="margin-top:0;" onclick="executeCabin('فوترة')">تسديد</button>
          </div>
        </div>
        <div id="cabinMsg" class="msg"></div>
      </div>
    </div>
  </div>

  <div id="sec-telecom" class="hidden">
    <div class="page-head"><span>شركة الاتصالات اليمنية</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <div style="font-weight:bold; color:#991b1b;">خدمات الهاتف الثابت والإنترنت (يمن نت / فايبر / 4G)</div>
        <input type="text" id="telecomPhone" class="field" placeholder="أدخل رقم الهاتف الثابت أو حساب الإنترنت" />
        <div id="telecomPackages"></div>
        <input type="text" id="telecomPkgName" class="field" placeholder="الخدمة / الباقة المختارة" />
        <input type="number" id="telecomPkgPrice" class="field" placeholder="المبلغ / السعر" />
        <div class="sub-actions">
          <button class="btn-soft" onclick="queryTelecom()">استعلام</button>
          <button class="btn-red" style="margin-top:0;" onclick="payTelecom()">تسديد</button>
        </div>
        <div id="telecomMsg" class="msg"></div>
      </div>
    </div>
  </div>

  <div id="sec-wifi" class="hidden">
    <div class="page-head"><span>كبينة WIFI وشبكات الواي فاي</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <div style="font-weight:bold; color:#991b1b;">شراء كرت WiFi (يُخصم من رصيد حسابك)</div>
        <select id="buyWifiNetwork" class="field" onchange="loadWifiCards()"><option value="">اختر الشبكة...</option></select>
        <div id="wifiCardsList"></div>
        <button class="btn-red" onclick="buySelectedWifiCard()">شراء الكرت وخصمه من الرصيد</button>
        <div id="wifiBuyMsg" class="msg"></div>
      </div>
      <div class="card">
        <div style="font-weight:bold; color:#047857;">إدارة الشبكات والكروت (للمدير)</div>
        <input type="text" id="newWifiNetName" class="field" placeholder="اسم الشبكة الجديدة (مثال: شبكة النجم)" />
        <button class="ok-btn" style="margin-top:8px;" onclick="addWifiNetwork()">إضافة اسم الشبكة</button>
        <hr style="margin:12px 0; border:0; border-top:1px solid #e5e7eb;" />
        <input type="text" id="cardTierLabel" class="field" placeholder="فئة الكرت (مثال: كرت فئة 300)" />
        <input type="number" id="cardTierPrice" class="field" placeholder="سعر الكرت بالريال (مثال: 300)" />
        <input type="number" id="cardTierCount" class="field" placeholder="عدد الكروت" value="5" />
        <button class="sec-btn" style="margin-top:8px;" onclick="addWifiCards()">إضافة الكروت وفئاتها وأسعارها</button>
        <div id="wifiAdminMsg" class="msg"></div>
      </div>
    </div>
  </div>

  <div id="sec-custom" class="hidden">
    <div class="page-head"><span id="customPageTitle">قسم مخصص</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <input type="text" id="customTitleInput" class="field" placeholder="تسمية هذا القسم" />
        <input type="text" id="customTargetInput" class="field" placeholder="رقم المستفيد / الكود" />
        <input type="number" id="customAmountInput" class="field" placeholder="المبلغ" />
        <button class="ok-btn" style="margin-top:8px;" onclick="saveCustomSlot()">حفظ اسم القسم</button>
        <button class="btn-red" onclick="executeCustomSlot()">تنفيذ وخصم من الرصيد</button>
        <div id="customMsg" class="msg"></div>
      </div>
    </div>
  </div>

  <div id="sec-admin" class="hidden">
      <div class="card" style="margin:12px;">
        <div style="font-weight:bold;color:#991b1b;margin-bottom:10px;">
          طلبات ترخيص الأجهزة الجديدة
        </div>
        <button class="sec-btn" onclick="loadDeviceRequests()">تحديث طلبات الأجهزة</button>
        <div id="deviceReviewMsg" class="msg"></div>
        <div id="deviceReviewBody" style="margin-top:10px;">
          اضغط تحديث طلبات الأجهزة لعرض الطلبات المعلقة.
        </div>
      </div>

<div class="page-head"><span>ادارة العملاء والموافقة والتغذية</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <div style="font-weight:bold; color:#991b1b;">الموافقة على طلبات الانتظار وتغذية حسابات العملاء</div>
        <input type="text" id="admAcc" class="field" placeholder="رقم حساب العميل" />
        <input type="number" id="admAmount" class="field" placeholder="مبلغ التغذية (مثال: 1000)" />
        <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
          <button class="ok-btn" onclick="adminApprove()">موافقة وتأكيد الحساب</button>
          <button class="btn-red" style="width:auto; margin-top:0;" onclick="adminTopup()">تغذية حساب العميل</button>
          <button class="sec-btn" onclick="loadAdminUsers()">تحديث القائمة</button>
        </div>
        <div id="adminMsg" class="msg"></div>
        <table>
          <thead><tr><th>الحساب</th><th>الاسم</th><th>الهاتف</th><th>الحالة</th><th>الرصيد</th><th>موافقة</th></tr></thead>
          <tbody id="usersBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div id="sec-reports" class="hidden">
    <div class="page-head"><span>تقارير</span><button class="back-btn" onclick="openPage('home')">العودة للرئيسية</button></div>
    <div style="padding:12px;">
      <div class="card">
        <button class="sec-btn" onclick="loadAll()">تحديث التقارير</button>
        <table>
          <thead><tr><th>#</th><th>القسم</th><th>النوع</th><th>الرقم/الكرت</th><th>التفاصيل</th><th>المبلغ</th><th>المتبقي</th><th>الحالة</th><th>الوقت</th></tr></thead>
          <tbody id="txBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div id="sec-account" class="hidden">
    <div class="page-head"><span>حسابي</span><button class="back-btn" onclick="loadAll()">تحديث</button></div>
    <div style="padding:12px;">
      <div class="profile-banner">
        <div class="profile-avatar">ح</div>
        <div id="profName" style="font-size:17px; font-weight:bold;">رهيب علي عبد سعيد احمد</div>
        <div style="font-size:12px; opacity:0.92; margin-top:2px;">خدمات الكندي فون</div>
        <div class="acc-pill">رقم حسابي: <span id="profAcc">27862</span></div>
        <div id="profPhone" style="font-size:13px; margin-top:8px;">738659127</div>
      </div>
      <div class="card" style="margin-top:12px;">
        <div class="grid-2">
          <button class="tile-btn" onclick="toggleProfileBox('upd-user')"><span class="tile-icon">م</span><span>تحديث اسم الدخول</span></button>
          <button class="tile-btn" onclick="toggleProfileBox('upd-pass')"><span class="tile-icon">ك</span><span>تحديث كلمة السر</span></button>
        </div>
        <div id="upd-user" class="hidden" style="margin-top:10px;">
          <input type="text" id="newUserNameInput" class="field" placeholder="أدخل الاسم الجديد" />
          <button class="btn-red" onclick="updateAccountProfile('name')">حفظ الاسم الجديد</button>
        </div>
        <div id="upd-pass" class="hidden" style="margin-top:10px;">
          <input type="password" id="newPassInput" class="field" placeholder="أدخل كلمة السر الجديدة" />
          <button class="btn-red" onclick="updateAccountProfile('pin')">حفظ كلمة السر الجديدة</button>
        </div>
        <div id="profileMsg" class="msg"></div>
      </div>
<div class="card">
        <div style="font-weight:bold; color:#991b1b; margin-bottom:6px;">الصلاحيات والتفويض</div>
        <div class="perm-row"><span>صلاحية الكبينة والباقات</span><span class="perm-badge">مفعّل</span></div>
        <div class="perm-row"><span>صلاحية كبينة WIFI والكروت</span><span class="perm-badge">مفعّل</span></div>
        <div class="perm-row" style="border-bottom:none;"><span>تغذية الحسابات</span><span class="perm-badge">بواسطة المدير فقط</span></div>
      </div>
    </div>
  </div>

  <div id="appBottomNav" class="bottom-nav hidden">
    <button class="nav-item active" id="nav-home" onclick="openPage('home')">الرئيسية</button>
    <button class="nav-item" id="nav-cabin" onclick="openPage('cabin')">خدمات</button>
    <button class="nav-item" id="nav-reports" onclick="openPage('reports')">تقرير</button>
    <button class="nav-item" id="nav-account" onclick="openPage('account')">حسابي</button>
    <button class="nav-item" id="nav-admin" onclick="openPage('admin')">المزيد</button>
  </div>

  <script>
    let currentAcc = null, isApprovedSession = false, realBalanceText = "0 ريال", balanceVisible = false, activeSubTab = "دفع مسبق", activeCustomSlot = 1, selectedWifiCardId = null;
    const FOURI_TIERS = [
      { f: "410", s: 496, d: "7 أيام" }, { f: "830", s: 1004, d: "30 يوم" }, { f: "1000", s: 1210, d: "30 يوم" },
      { f: "1250", s: 1513, d: "40 يوم" }, { f: "2500", s: 3025, d: "60 يوم" }, { f: "5000", s: 6050, d: "90 يوم" }, { f: "7500", s: 9075, d: "90 يوم" }
    ];
    const PKGS_DB = {
      YOU_73: [
        { code: "2904", title: "باقة السعر الموحد سوا 300", desc: "300 رسالة + 300 دقيقة + 500 ميجا", price: 1000 },
        { code: "4901", title: "باقة السعر الموحد مكس 1200", desc: "1 جيجا فورجي طوال اليوم صلاحية شهر", price: 1500 },
        { code: "5102", title: "باقات مكس الشهرية", desc: "إنترنت + دقائق + رسائل شهرية", price: 2200 },
        { code: "6201", title: "باقات التواصل الاجتماعي (واتساب)", desc: "مخصصة للتواصل الاجتماعي", price: 800 }
      ],
      YEMEN_MOBILE_77: [
        { code: "7701", title: "باقة يمن موبايل الشهرية", desc: "رصيد إنترنت ودقائق يمن موبايل", price: 2500 },
        { code: "7702", title: "باقة نت ومكالمات 77", desc: "صلاحية أسبوعية / شهرية", price: 1500 },
        { code: "7703", title: "باقة تواصل اجتماعي 77", desc: "واتساب وسناب وتطبيقات", price: 700 }
      ],
      SABAFON_71: [
        { code: "7101", title: "باقة سبافون الشهرية", desc: "باقة سبافون (71 / 70)", price: 2000 },
        { code: "7102", title: "باقة سبافون أسبوعية", desc: "إنترنت ومكالمات سبافون", price: 1000 },
        { code: "7103", title: "باقة مكالمات سبافون", desc: "دقائق محلية", price: 600 }
      ],
      YEMEN_4G_78: [
        { code: "7801", title: "باقة يمن 4G شهرية", desc: "إنترنت 4G سريع", price: 3000 },
        { code: "7802", title: "باقة يمن 4G أسبوعية", desc: "إنترنت 4G أسبوعي", price: 1200 }
      ]
    };
    const TELECOM_PKGS = [
      { code: "YN-100", title: "باقة يمن نت شهرية", desc: "إنترنت ثابت شهري", price: 3500 },
      { code: "FB-200", title: "باقة فايبر منزلية", desc: "إنترنت فايبر عالي السرعة", price: 6000 },
      { code: "LL-50", title: "سداد فاتورة الهاتف الثابت", desc: "تسديد الهاتف الأرضي", price: 1500 }
    ];
    function toggleQuickMenu() { document.getElementById("quickPop").classList.toggle("hidden"); }
    function togglePassVisibility() { const i = document.getElementById("loginPassword"); i.type = i.type === "password" ? "text" : "password"; }
    function quickDemoFill() { document.getElementById("loginIdentifier").value = "27862"; document.getElementById("loginPassword").value = "1234"; }
    function showBox(el, text, isErr=false) { el.style.display = "block"; el.className = isErr ? "msg err" : "msg"; el.textContent = text; }
    function showAuthMode(mode) {
      document.getElementById("auth-login-box").classList.toggle("hidden", mode !== "login");
      document.getElementById("auth-signup-box").classList.toggle("hidden", mode !== "signup");
      document.getElementById("auth-recover-box").classList.toggle("hidden", mode !== "recover");
      document.getElementById("authMsg").style.display = "none";
    }
    function logoutToAuth() {
      currentAcc = null;
      isApprovedSession = false;
      document.getElementById("loginPassword").value = "";
      openPage("auth");
    }
    function openPage(sec) {
      if (sec !== "auth" && (!currentAcc || !isApprovedSession)) sec = "auth";
      const navEl = document.getElementById("appBottomNav");
      if (sec === "auth") { navEl.classList.add("hidden"); document.body.classList.add("no-nav"); }
      else { navEl.classList.remove("hidden"); document.body.classList.remove("no-nav"); }
      ["auth", "home", "cabin", "telecom", "wifi", "custom", "admin", "reports", "account"].forEach(p => {
        const el = document.getElementById(`sec-${p}`);
        if (el) el.classList.toggle("hidden", p !== sec);
      });
      ["home", "cabin", "reports", "account", "admin"].forEach(n => {
        const nav = document.getElementById(`nav-${n}`);
        if (nav) nav.classList.toggle("active", n === sec);
      });
      if (sec === "admin") loadAdminUsers();
      else if (sec === "wifi") loadWifiNetworks();
      else if (sec === "telecom") renderTelecomPackages();
      else if (["home", "cabin", "reports", "account"].includes(sec)) loadAll();
    }
    function toggleProfileBox(boxId) {
      document.getElementById("upd-user").classList.toggle("hidden", boxId !== "upd-user");
      document.getElementById("upd-pass").classList.toggle("hidden", boxId !== "upd-pass");
    }
    async function updateAccountProfile(kind) {
      const msgEl = document.getElementById("profileMsg");
      const payload = { account_number: currentAcc };
      if (kind === "name") payload.name = document.getElementById("newUserNameInput").value.trim();
      if (kind === "pin") payload.pin = document.getElementById("newPassInput").value.trim();
      const res = await fetch("/account/update", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذر التحديث", true);
      if (kind === "name") document.getElementById("newUserNameInput").value = "";
      if (kind === "pin") document.getElementById("newPassInput").value = "";
      await loadAccount();
      showBox(msgEl, kind === "name" ? "تم تحديث اسم الدخول بنجاح" : "تم تحديث كلمة السر بنجاح");
    }
    function openCustomSlot(slotNum) {
      activeCustomSlot = slotNum;
      const lbl = document.getElementById(`slotLabel${slotNum}`).textContent;
      document.getElementById("customPageTitle").textContent = lbl === "اختر" ? `قسم مخصص #${slotNum}` : lbl;
      document.getElementById("customTitleInput").value = lbl === "اختر" ? "" : lbl;
      document.getElementById("customMsg").style.display = "none";
      openPage("custom");
    }
    function saveCustomSlot() {
      const title = document.getElementById("customTitleInput").value.trim();
      if (!title) return;
      document.getElementById(`slotLabel${activeCustomSlot}`).textContent = title;
      document.getElementById("customPageTitle").textContent = title;
      showBox(document.getElementById("customMsg"), `تم حفظ اسم القسم: ${title}`);
    }
    async function executeCustomSlot() {
      const msgEl = document.getElementById("customMsg");
      const title = document.getElementById("customPageTitle").textContent;
      const target = document.getElementById("customTargetInput").value.trim();
      const amount = parseFloat(document.getElementById("customAmountInput").value || "0");
      const res = await fetch("/operations/execute", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ account_number: currentAcc, provider: title, service_type: "خدمة مخصصة", target, package_or_bill: title, amount })
      });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "فشلت العملية", true);
      await loadAll();
      showBox(msgEl, `تم التنفيذ — الرصيد المتبقي: ${data.balance_after} ريال`);
    }
    function toggleBalance() { balanceVisible = !balanceVisible; document.getElementById("heroBalance").textContent = balanceVisible ? realBalanceText : "********"; }
    function setCabinMode(btn) {
      document.querySelectorAll(".mode-5 .pill").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const mode = btn.dataset.m;
      ["رصيد", "فوري", "باقات", "جملة", "فوترة"].forEach(m => document.getElementById(`view-${m}`).classList.toggle("hidden", m !== mode));
    }
    function setSubTab(btn, st) {
      document.querySelectorAll(".sub-3 .pill").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      activeSubTab = st;
      renderCabinPackages();
    }
    function calcNetAfterTax() {
      const amt = parseFloat(document.getElementById("rasedAmount").value || "0");
      document.getElementById("rasedNet").value = amt > 0 ? `${(amt / 1.21).toFixed(2)} ريال` : "";
    }
    function renderFouriTiers() {
      const grid = document.getElementById("fouriGrid");
      grid.innerHTML = "";
      FOURI_TIERS.forEach(item => {
        const box = document.createElement("div");
        box.className = "fouri-box";
        box.innerHTML = `<div style="font-size:11px;">فئة = <b>${item.f}</b></div><div style="font-size:12px; margin-top:4px;">السعر: <b>${item.s}</b> ريال</div><div style="font-size:11px; margin-top:4px;">${item.d}</div>`;
        box.onclick = () => {
          document.querySelectorAll(".fouri-box").forEach(x => x.classList.remove("selected"));
          box.classList.add("selected");
          document.getElementById("fouriPkg").value = `فئة ${item.f} (${item.d})`;
          document.getElementById("fouriPrice").value = item.s;
        };
        grid.appendChild(box);
      });
    }
    function detectCompanyFromPhone() {
      const p = document.getElementById("cabinPhone").value.trim();
      const sel = document.getElementById("cabinCompany");
      if (p.startsWith("73")) sel.value = "YOU_73";
      else if (p.startsWith("77")) sel.value = "YEMEN_MOBILE_77";
      else if (p.startsWith("71") || p.startsWith("70")) sel.value = "SABAFON_71";
      else if (p.startsWith("78")) sel.value = "YEMEN_4G_78";
      else return;
      renderCabinPackages();
    }
    function renderCabinPackages() {
      const comp = document.getElementById("cabinCompany").value;
      const compTitle = document.getElementById("cabinCompany").selectedOptions[0]?.textContent || comp;
      document.getElementById("companyDetected").textContent = `الشركة: ${compTitle} (${activeSubTab})`;
      const listEl = document.getElementById("packagesList");
      listEl.innerHTML = "";
      (PKGS_DB[comp] || PKGS_DB.YOU_73).forEach(it => {
        const card = document.createElement("div");
        card.className = "pkg-card";
        card.innerHTML = `<div style="display:flex; justify-content:space-between; font-weight:bold; font-size:13px;"><span>${it.title}</span><span style="color:#991b1b;">${it.price} ريال</span></div><div style="font-size:11px; color:#4b5563; margin-top:4px;">كود: ${it.code} — ${it.desc}</div>`;
        card.onclick = () => {
          document.querySelectorAll(".pkg-card").forEach(c => c.classList.remove("selected"));
          card.classList.add("selected");
          document.getElementById("selectedPkgName").value = `${it.title} (${it.code})`;
          document.getElementById("selectedPkgPrice").value = it.price;
        };
        listEl.appendChild(card);
      });
    }
    function queryBill() {
      const target = document.getElementById("cabinPhone").value.trim();
      if (!target) return showBox(document.getElementById("cabinMsg"), "أدخل الرقم للاستعلام", true);
      showBox(document.getElementById("cabinMsg"), `تم الاستعلام عن الرقم (${target}) — الحالة: متاح للتسديد`);
    }
    async function executeCabin(mode) {
      const msgEl = document.getElementById("cabinMsg");
      const compLabel = document.getElementById("cabinCompany").selectedOptions[0]?.textContent || "";
      const target = document.getElementById("cabinPhone").value.trim();
      let pkgDetail = "", amount = 0;
      if (mode === "رصيد") { amount = parseFloat(document.getElementById("rasedAmount").value || "0"); pkgDetail = document.getElementById("rasedNet").value || "شحن رصيد"; }
      else if (mode === "فوري") { pkgDetail = document.getElementById("fouriPkg").value || "فوري"; amount = parseFloat(document.getElementById("fouriPrice").value || "0"); }
      else if (mode === "باقات") { pkgDetail = document.getElementById("selectedPkgName").value || "باقة"; amount = parseFloat(document.getElementById("selectedPkgPrice").value || "0"); }
      else if (mode === "جملة") { const q = parseFloat(document.getElementById("jomlaQty").value || "0"); pkgDetail = `كمية جملة: ${q}`; amount = q; }
      else if (mode === "فوترة") { pkgDetail = "سداد فوترة"; amount = parseFloat(document.getElementById("fatoraQty").value || "0"); }
      const res = await fetch("/operations/execute", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ account_number: currentAcc, provider: "كبينة السداد", service_type: `${compLabel} - ${mode}`, target, package_or_bill: pkgDetail, amount })
      });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "فشلت العملية", true);
      await loadAll();
      showBox(msgEl, `تم التسديد (#${data.transaction_id}) — الرصيد المتبقي: ${data.balance_after} ريال`);
    }
    function renderTelecomPackages() {
      const el = document.getElementById("telecomPackages");
      el.innerHTML = "";
      TELECOM_PKGS.forEach(it => {
        const card = document.createElement("div");
        card.className = "pkg-card";
        card.innerHTML = `<div style="display:flex; justify-content:space-between; font-weight:bold; font-size:13px;"><span>${it.title}</span><span style="color:#991b1b;">${it.price} ريال</span></div><div style="font-size:11px; color:#4b5563; margin-top:4px;">${it.desc}</div>`;
        card.onclick = () => { document.getElementById("telecomPkgName").value = it.title; document.getElementById("telecomPkgPrice").value = it.price; };
        el.appendChild(card);
      });
    }
    function queryTelecom() {
      const ph = document.getElementById("telecomPhone").value.trim();
      if (!ph) return showBox(document.getElementById("telecomMsg"), "أدخل رقم الهاتف الثابت أو الإنترنت", true);
      showBox(document.getElementById("telecomMsg"), `استعلام الاتصالات اليمنية للرقم (${ph}): جاهز للتسديد`);
    }
    async function payTelecom() {
      const msgEl = document.getElementById("telecomMsg");
      const res = await fetch("/operations/execute", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          account_number: currentAcc, provider: "الاتصالات اليمنية", service_type: "ثابت / إنترنت",
          target: document.getElementById("telecomPhone").value.trim(),
          package_or_bill: document.getElementById("telecomPkgName").value.trim() || "خدمة الاتصالات اليمنية",
          amount: parseFloat(document.getElementById("telecomPkgPrice").value || "0")
        })
      });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "فشل التسديد", true);
      await loadAll();
      showBox(msgEl, `تم التسديد — الرصيد المتبقي: ${data.balance_after} ريال`);
    }
    async function loadWifiNetworks() {
      const res = await fetch("/wifi/networks");
      const data = await res.json();
      const sel = document.getElementById("buyWifiNetwork");
      const prev = sel.value;
      sel.innerHTML = `<option value="">اختر الشبكة...</option>`;
      (data.networks || []).forEach(n => { const o = document.createElement("option"); o.value = n.name; o.textContent = n.name; sel.appendChild(o); });
      if (prev) sel.value = prev;
      else if (data.networks && data.networks.length) sel.value = data.networks[0].name;
      await loadWifiCards();
    }
    async function addWifiNetwork() {
      const msgEl = document.getElementById("wifiAdminMsg");
      const name = document.getElementById("newWifiNetName").value.trim();
      const res = await fetch("/wifi/networks", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ name }) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذرت الإضافة", true);
      document.getElementById("newWifiNetName").value = "";
      showBox(msgEl, `تمت إضافة الشبكة: ${data.name}`);
      await loadWifiNetworks();
      document.getElementById("buyWifiNetwork").value = data.name;
      await loadWifiCards();
    }
    async function addWifiCards() {
      const msgEl = document.getElementById("wifiAdminMsg");
      const payload = {
        network_name: document.getElementById("buyWifiNetwork").value,
        tier_label: document.getElementById("cardTierLabel").value.trim(),
        price: parseFloat(document.getElementById("cardTierPrice").value || "0"),
        count: parseInt(document.getElementById("cardTierCount").value || "1", 10)
      };
      const res = await fetch("/wifi/cards", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذرت إضافة الكروت", true);
      document.getElementById("cardTierLabel").value = "";
      document.getElementById("cardTierPrice").value = "";
      showBox(msgEl, `تمت إضافة ${data.added} كرت لشبكة (${payload.network_name})`);
      await loadWifiCards();
    }
    async function loadWifiCards() {
      const net = document.getElementById("buyWifiNetwork").value;
      const listEl = document.getElementById("wifiCardsList");
      listEl.innerHTML = "";
      selectedWifiCardId = null;
      if (!net) return;
      const res = await fetch(`/wifi/cards?network=${encodeURIComponent(net)}`);
      const data = await res.json();
      const cards = data.cards || [];
      if (!cards.length) { listEl.innerHTML = `<div style="font-size:12px; color:#6b7280; margin-top:8px;">لا توجد كروت متاحة حالياً.</div>`; return; }
      cards.forEach(c => {
        const div = document.createElement("div");
        div.className = "pkg-card";
        div.innerHTML = `<div style="display:flex; justify-content:space-between; font-weight:bold; font-size:13px;"><span>${c.tier_label}</span><span style="color:#047857;">السعر: ${c.price} ريال</span></div><div style="font-size:11px; color:#4b5563; margin-top:4px;">الشبكة: ${c.network_name}</div>`;
        div.onclick = () => { document.querySelectorAll("#wifiCardsList .pkg-card").forEach(x => x.classList.remove("selected")); div.classList.add("selected"); selectedWifiCardId = c.id; };
        listEl.appendChild(div);
      });
    }
    async function buySelectedWifiCard() {
      const msgEl = document.getElementById("wifiBuyMsg");
      if (!selectedWifiCardId) return showBox(msgEl, "اختر فئة الكرت أولاً", true);
      const res = await fetch("/wifi/buy", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ account_number: currentAcc, card_id: selectedWifiCardId }) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذر شراء الكرت", true);
      await loadAll();
      await loadWifiCards();
      showBox(msgEl, `تم الشراء! كود الكرت: ${data.card_code} | الفئة: ${data.tier_label} | السعر المخصوم: ${data.price} ريال | الرصيد المتبقي: ${data.balance_after} ريال`);
    }
    function getKandiDeviceId() {
      let id = localStorage.getItem("kandi_device_id");
      if (!id) {
        id = (crypto.randomUUID ? crypto.randomUUID() :
          "kd-" + Date.now() + "-" + Math.random().toString(36).slice(2)) +
          "-" + Math.random().toString(36).slice(2);
        localStorage.setItem("kandi_device_id", id);
      }
      return id;
    }

    async function doLogin() {
      const msgEl = document.getElementById("authMsg");
      const res = await fetch("/account/login", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          identifier: document.getElementById("loginIdentifier").value.trim(),
          password: document.getElementById("loginPassword").value.trim(),
          device_id: getKandiDeviceId()
        })
      });
      const data = await res.json();
      if (!res.ok) { isApprovedSession = false; return showBox(msgEl, data.detail || "تعذر الدخول", true); }
      currentAcc = data.account_number; isApprovedSession = true;
      await loadAll(); openPage("home");
    }
    async function doSignup() {
      const msgEl = document.getElementById("authMsg");
      const payload = {
        account_number: document.getElementById("newAcc").value.trim(), name: document.getElementById("newName").value.trim(),
        phone: document.getElementById("newPhone").value.trim(), pin: document.getElementById("newPin").value.trim()
      };
      const res = await fetch("/account/signup", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذر فتح الحساب", true);
      showBox(msgEl, `تم إنشاء الحساب (${data.account_number}) — بانتظار موافقة الإدارة قبل الدخول.`);
    }
    async function doRecover() {
      const msgEl = document.getElementById("authMsg");
      const res = await fetch("/account/recover-phone", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ phone: document.getElementById("recPhone").value.trim() }) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "لم يتم العثور على حساب", true);
      showBox(msgEl, data.detail || "استعادة كلمة المرور غير متاحة حاليًا. يرجى مراجعة الإدارة.");
    }
    async function loadAccount() {
      if (!currentAcc) return;
      const res = await fetch(`/account/${encodeURIComponent(currentAcc)}`);
      const data = await res.json();
      if (res.ok) {
        document.getElementById("heroName").textContent = data.name;
        document.getElementById("heroAcc").textContent = data.account_number;
        document.getElementById("profName").textContent = data.name;
        document.getElementById("profAcc").textContent = data.account_number;
        document.getElementById("profPhone").textContent = data.phone;
        realBalanceText = `${data.balance} ريال`;
        document.getElementById("heroBalance").textContent = balanceVisible ? realBalanceText : "********";
        document.getElementById("cabinBalance").textContent = realBalanceText;
      }
    }
    async function loadReports() {
      if (!currentAcc) return;
      const res = await fetch(`/reports/${encodeURIComponent(currentAcc)}`);
      const data = await res.json();
      const tbody = document.getElementById("txBody");
      tbody.innerHTML = "";
      (data.transactions || []).forEach(tx => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>${tx.id}</td><td>${tx.provider}</td><td>${tx.service_type}</td><td>${tx.target}</td><td>${tx.package_or_bill || "-"}</td><td>${tx.amount}</td><td>${tx.balance_after}</td><td>${tx.status}</td><td>${tx.created_at}</td>`;
        tbody.appendChild(tr);
      });
    }

    async function loadPaymentRequests() {
      const box = document.getElementById("paymentReviewBody");
      const msg = document.getElementById("paymentReviewMsg");
      box.textContent = "جارٍ تحميل الطلبات...";
      try {
        const res = await fetch("/payments/review");
        const data = await res.json();
        if (!res.ok) {
          box.textContent = data.error || "غير مصرح بعرض الطلبات";
          return;
        }

        const items = data.requests || [];
        if (!items.length) {
          box.textContent = "لا توجد طلبات معلقة حالياً.";
          return;
        }

        box.replaceChildren();
        for (const item of items) {
          const card = document.createElement("div");
          card.className = "card";
          card.style.margin = "8px 0";
          card.style.padding = "10px";

          const fields = [
            ["الحساب", item.account_number],
            ["وسيلة الدفع", item.provider],
            ["المبلغ", item.amount + " ريال"],
            ["رقم الحوالة", item.reference],
            ["هاتف المرسل", item.sender_phone],
            ["وقت الطلب", item.created_at || ""]
          ];

          for (const [label, value] of fields) {
            const row = document.createElement("div");
            row.textContent = label + ": " + String(value ?? "");
            card.appendChild(row);
          }

          const approve = document.createElement("button");
          approve.className = "ok-btn";
          approve.textContent = "اعتماد بعد التحقق";
          approve.onclick = () => reviewPaymentRequest(item.id, "approve");

          const reject = document.createElement("button");
          reject.className = "btn-red";
          reject.textContent = "رفض الطلب";
          reject.onclick = () => reviewPaymentRequest(item.id, "reject");

          card.append(approve, reject);
          box.appendChild(card);
        }
      } catch (e) {
        box.textContent = "تعذر الاتصال بالخادم.";
      }
    }

    async function reviewPaymentRequest(id, decision) {
      const action = decision === "approve" ? "اعتماد هذا الطلب وإضافة الرصيد؟" : "رفض هذا الطلب؟";
      if (!confirm(action)) return;

      const msg = document.getElementById("paymentReviewMsg");
      try {
        const res = await fetch("/payments/review/" + encodeURIComponent(id), {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({decision})
        });
        const data = await res.json();

        if (!res.ok) {
          showBox(msg, data.error || "تعذرت مراجعة الطلب", true);
          return;
        }

        showBox(msg, data.message || "تمت مراجعة الطلب");
        await loadPaymentRequests();
        if (typeof loadAdminUsers === "function") await loadAdminUsers();
        if (typeof loadAll === "function") await loadAll();
      } catch (e) {
        showBox(msg, "تعذر الاتصال بالخادم", true);
      }
    }

    async function loadDeviceRequests() {
      const box = document.getElementById("deviceReviewBody");
      const msg = document.getElementById("deviceReviewMsg");
      if (!box) return;
      box.textContent = "جارٍ تحميل طلبات الأجهزة...";
      try {
        const res = await fetch("/devices/review");
        const data = await res.json();
        if (!res.ok) {
          box.textContent = data.detail || data.error || "غير مصرح بعرض طلبات الأجهزة";
          return;
        }
        const items = data.requests || [];
        if (!items.length) {
          box.textContent = "لا توجد طلبات أجهزة معلقة حالياً.";
          return;
        }
        box.replaceChildren();
        for (const item of items) {
          const card = document.createElement("div");
          card.className = "card";
          card.style.margin = "8px 0";
          card.style.padding = "10px";

          const rows = [
            ["الحساب", item.account_number],
            ["معرّف الطلب", item.request_id],
            ["وقت الطلب", item.created_at || ""]
          ];
          for (const [label, val] of rows) {
            const div = document.createElement("div");
            div.textContent = label + ": " + String(val ?? "");
            card.appendChild(div);
          }

          const approveBtn = document.createElement("button");
          approveBtn.className = "ok-btn";
          approveBtn.textContent = "ترخيص الجهاز";
          approveBtn.onclick = () => reviewDeviceRequest(item.request_id, "approve");

          const rejectBtn = document.createElement("button");
          rejectBtn.className = "btn-red";
          rejectBtn.textContent = "رفض الجهاز";
          rejectBtn.onclick = () => reviewDeviceRequest(item.request_id, "reject");

          card.append(approveBtn, rejectBtn);
          box.appendChild(card);
        }
      } catch (e) {
        box.textContent = "تعذر الاتصال بالخادم.";
      }
    }

    async function reviewDeviceRequest(requestId, decision) {
      const msg = document.getElementById("deviceReviewMsg");
      const promptText = decision === "approve" ? "اعتماد وترخيص هذا الجهاز؟" : "رفض طلب هذا الجهاز؟";
      if (!confirm(promptText)) return;
      try {
        const res = await fetch("/devices/review/" + encodeURIComponent(requestId), {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ decision })
        });
        const data = await res.json();
        if (!res.ok) {
          return showBox(msg, data.detail || data.error || "تعذرت مراجعة طلب الجهاز", true);
        }
        showBox(msg, decision === "approve" ? "تم ترخيص الجهاز بنجاح" : "تم رفض طلب الجهاز");
        await loadDeviceRequests();
      } catch (e) {
        showBox(msg, "تعذر الاتصال بالخادم", true);
      }
    }

    async function loadAdminUsers() {
      const res = await fetch("/admin/users");
      const data = await res.json();
      const tbody = document.getElementById("usersBody");
      tbody.innerHTML = "";
      (data.users || []).forEach(u => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>${u.account_number}</td><td>${u.name}</td><td>${u.phone}</td><td>${u.status === "approved" ? "مفعّل" : "بانتظار التأكيد"}</td><td>${u.balance}</td><td><button class="ok-btn" onclick="selectAndApprove('${u.account_number}')">تأكيد</button></td>`;
        tr.onclick = () => { document.getElementById("admAcc").value = u.account_number; };
        tbody.appendChild(tr);
      });
    }
    async function selectAndApprove(acc) { document.getElementById("admAcc").value = acc; await adminApprove(); }
    async function adminApprove() {
      const msgEl = document.getElementById("adminMsg");
      const acc = document.getElementById("admAcc").value.trim();
      const res = await fetch("/admin/approve", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ account_number: acc }) });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.detail || "تعذر التأكيد", true);
      showBox(msgEl, `تمت الموافقة وتأكيد الحساب ${data.account_number} (${data.name})`);
      loadAdminUsers();
    }
    async function adminTopup() {
      const msgEl = document.getElementById("adminMsg");
      const account_number = document.getElementById("admAcc").value.trim();
      const amount = Number(document.getElementById("admAmount").value);
      if (!account_number || !amount || amount <= 0) {
        return showBox(msgEl, "أدخل رقم حساب العميل ومبلغ التغذية", true);
      }
      const res = await fetch("/payments/admin-topup", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ account_number, amount })
      });
      const data = await res.json();
      if (!res.ok) return showBox(msgEl, data.error || data.detail || "تعذرت التغذية", true);
      document.getElementById("admAmount").value = "";
      showBox(msgEl, data.message || "تمت تغذية الحساب بنجاح");
      await loadAdminUsers();
    }

  try {
    const res = await fetch("/payments/admin-topup", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) return showBox(msg, data.error || "تعذر إرسال الطلب", true);

    showBox(msg, data.message || "تم إرسال الطلب");
    document.getElementById("paymentAmount").value = "";
    document.getElementById("paymentReference").value = "";
    document.getElementById("paymentSenderPhone").value = "";
    await loadMyPayments();
  } catch (e) {
    showBox(msg, "تعذر الاتصال بالخادم", true);
  }
}

    const items = data.requests || [];
    if (!items.length) {
      box.textContent = "لا توجد طلبات تغذية حتى الآن.";
      return;
    }

    const labels = {
      pending: "قيد المراجعة",
      approved: "تمت الموافقة",
      rejected: "مرفوض"
    };

    box.innerHTML = items.map(item => `
      <div class="card" style="margin:8px 0;padding:10px;">
        <div>الوسيلة: ${escapePaymentText(item.provider)}</div>
        <div>المبلغ: ${Number(item.amount).toLocaleString("en-US")} ريال</div>
        <div>رقم الحوالة: ${escapePaymentText(item.reference)}</div>
        <div>الحالة: ${labels[item.status] || "غير معروفة"}</div>
        <div style="font-size:11px;color:#777;">${escapePaymentText(item.created_at || "")}</div>
      </div>
    `).join("");
  } catch (e) {
    box.textContent = "تعذر الاتصال بالخادم";
  }
}

function escapePaymentText(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  }[ch]));
}

async function loadAll() { await loadAccount(); await loadReports(); }
    renderFouriTiers(); renderCabinPackages(); renderTelecomPackages();
  </script>
</body>
</html>
"""


@app.get("/")
def home():
    return render_template_string(HTML_PAGE)


@app.get("/account/<account_number>")
def get_account(account_number):
    try:
        import central_db
        u = central_db.get_user(account_number)

        if not u:
            return jsonify({"detail": "الحساب غير موجود"}), 404

        return jsonify({
            "account_number": str(u.get("account_number", account_number)),
            "name": u.get("name", ""),
            "phone": u.get("phone", ""),
            "status": u.get("status", ""),
            "balance": u.get("balance", 0)
        })
    except Exception:
        app.logger.exception("Firebase account read failed")
        return jsonify({"detail": "تعذر تحميل بيانات الحساب المركزية"}), 503



@app.post("/account/update")
def update_account():
    data = request.get_json(silent=True) or {}
    acc = str(session.get("account_number", "")).strip()

    if not acc:
        return jsonify({"detail": "انتهت جلسة الدخول، سجّل الدخول مجدداً"}), 401

    new_name = str(data.get("name", "")).strip()
    new_pin = str(data.get("pin", "")).strip()

    if not new_name and not new_pin:
        return jsonify({"detail": "لا توجد بيانات لتحديثها"}), 400

    try:
        import central_db

        if new_name:
            central_db.update_user_profile(acc, name=new_name)

        if new_pin:
            if len(new_pin) < 6:
                return jsonify({"detail": "كلمة المرور الجديدة يجب ألا تقل عن 6 أحرف"}), 400

            password_hash = generate_password_hash(new_pin)
            central_db.update_user_password(acc, password_hash)

        return jsonify({"updated": True})

    except ValueError as e:
        return jsonify({"detail": str(e)}), 400
    except Exception:
        app.logger.exception("Firebase account update failed")
        return jsonify({"detail": "تعذر تحديث بيانات الحساب المركزية"}), 503


@app.post("/account/login")
def login():
    data = request.get_json(silent=True) or {}
    identifier = str(data.get("identifier", "")).strip()
    password = str(data.get("password", "")).strip()

    if not identifier or not password:
        return jsonify({
            "detail": "أدخل رقم الحساب أو الهاتف وكلمة المرور"
        }), 400

    try:
        import central_db

        user = central_db.get_user(identifier)

        if not user:
            matches = [
                u for u in central_db.list_users()
                if str(u.get("phone", "")).strip() == identifier
            ]

            if len(matches) > 1:
                return jsonify({
                    "detail": "رقم الهاتف مرتبط بأكثر من حساب، راجع الإدارة"
                }), 409

            user = matches[0] if matches else None

        if not user:
            return jsonify({
                "detail": "الحساب أو رقم الهاتف غير موجود"
            }), 404

        stored_hash = str(user.get("password_hash", "")).strip()

        if stored_hash:
            password_ok = check_password_hash(stored_hash, password)
        else:
            # دعم مؤقت للحسابات القديمة حتى تتم ترقية كلمات مرورها.
            password_ok = str(user.get("pin", "")) == password

        if not password_ok:
            return jsonify({"detail": "كلمة المرور غير صحيحة"}), 401

        if user.get("status") != "approved":
            return jsonify({
                "detail": "الحساب بانتظار موافقة الإدارة"
            }), 403

        device_id = str(data.get("device_id", "")).strip()
        from device_handler import check_device_login
        device_ok, device_message = check_device_login(
            str(user.get("account_number", identifier)), device_id
        )
        if not device_ok:
            return jsonify({"detail": device_message, "device_pending": True}), 403

        return jsonify({
            "account_number": str(user.get("account_number", "")),
            "name": user.get("name", ""),
            "balance": user.get("balance", 0)
        })

    except Exception:
        app.logger.exception("Firebase login failed")
        return jsonify({
            "detail": "تعذر الاتصال بقاعدة البيانات المركزية"
        }), 503


@app.post("/account/signup")
def signup():
    data = request.get_json(silent=True) or {}

    acc = str(data.get("account_number", "")).strip()
    name = str(data.get("name", "")).strip()
    phone = str(data.get("phone", "")).strip()
    pin = str(data.get("pin", "")).strip()

    if not acc or not name or not phone or not pin:
        return jsonify({
            "detail": "أدخل رقم الحساب والاسم والهاتف وكلمة المرور"
        }), 400

    if len(pin) < 6:
        return jsonify({
            "detail": "كلمة المرور يجب ألا تقل عن 6 أحرف"
        }), 400

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    user_data = {
        "account_number": acc,
        "name": name,
        "phone": phone,
        "password_hash": generate_password_hash(pin),
        "status": "pending",
        "balance": 0.0,
        "created_at": now
    }

    try:
        import central_db
        central_db.create_user(user_data)

        return jsonify({
            "account_number": acc,
            "name": name,
            "phone": phone,
            "status": "pending"
        }), 201

    except ValueError as e:
        return jsonify({"detail": str(e)}), 409
    except Exception:
        app.logger.exception("Firebase signup failed")
        return jsonify({
            "detail": "تعذر إنشاء الحساب في قاعدة البيانات المركزية"
        }), 503

@app.post("/account/recover-phone")
def recover_phone():
    data = request.get_json(force=True)
    phone = str(data.get("phone", "")).strip()
    with get_db() as conn:
        u = conn.execute("SELECT account_number, name, phone, pin, status, balance FROM users WHERE phone = ? ORDER BY id DESC", (phone,)).fetchone()
        return jsonify(dict(u)) if u else (jsonify({"detail": "لا يوجد حساب مسجل بهذا الرقم"}), 404)


@app.get("/wifi/networks")
def wifi_networks():
    with get_db() as conn:
        rows = conn.execute("SELECT id, name FROM wifi_networks ORDER BY id ASC").fetchall()
    return jsonify({"networks": [dict(r) for r in rows]})


@app.post("/wifi/networks")
def create_wifi_network():
    data = request.get_json(force=True)
    name = str(data.get("name", "")).strip()
    if not name:
        return jsonify({"detail": "أدخل اسم الشبكة"}), 400
    with get_db() as conn:
        conn.execute("INSERT OR IGNORE INTO wifi_networks (name) VALUES (?)", (name,))
        conn.commit()
    return jsonify({"name": name})


@app.get("/wifi/cards")
def get_wifi_cards():
    network = str(request.args.get("network", "")).strip()
    with get_db() as conn:
        rows = conn.execute("SELECT id, network_name, tier_label, price FROM wifi_cards WHERE network_name = ? AND is_sold = 0 ORDER BY price ASC, id ASC", (network,)).fetchall()
    return jsonify({"cards": [dict(r) for r in rows]})


@app.post("/wifi/cards")
def create_wifi_cards():
    data = request.get_json(force=True)
    network_name = str(data.get("network_name", "")).strip()
    tier_label = str(data.get("tier_label", "")).strip()
    price = float(data.get("price", 0) or 0)
    count = max(1, min(50, int(data.get("count", 1) or 1)))
    if not network_name or not tier_label or price <= 0:
        return jsonify({"detail": "اختر الشبكة وأدخل فئة الكرت وسعراً أكبر من صفر"}), 400
    with get_db() as conn:
        for _ in range(count):
            conn.execute("INSERT INTO wifi_cards (network_name, tier_label, price, card_code, is_sold) VALUES (?, ?, ?, ?, 0)", (network_name, tier_label, price, f"WF-{random.randint(100000, 999999)}"))
        conn.commit()
    return jsonify({"added": count})


@app.post("/wifi/buy")
def buy_wifi_card():
    data = request.get_json(force=True)
    acc = str(data.get("account_number", "")).strip()
    card_id = int(data.get("card_id", 0) or 0)
    with get_db() as conn:
        u = conn.execute("SELECT account_number, name, phone, pin, balance, status, created_at FROM users WHERE account_number = ?", (acc,)).fetchone()
        if not u or u["status"] != "approved":
            return jsonify({"detail": "الحساب غير موجود أو غير مفعّل"}), 403
        card = conn.execute("SELECT id, network_name, tier_label, price, card_code, is_sold FROM wifi_cards WHERE id = ?", (card_id,)).fetchone()
        if not card or card["is_sold"]:
            return jsonify({"detail": "الكرت غير متوفر"}), 404
        price, before = float(card["price"]), float(u["balance"])
        if before < price:
            return jsonify({"detail": "الرصيد غير كافٍ"}), 400
        after = before - price
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE users SET balance = ? WHERE account_number = ?", (after, acc))
        conn.execute("UPDATE wifi_cards SET is_sold = 1, bought_by = ? WHERE id = ?", (acc, card_id))
        conn.execute("INSERT INTO transactions (account_number, provider, service_type, target, package_or_bill, amount, balance_before, balance_after, status, created_at) VALUES (?, 'كبينة WIFI', 'شراء كرت واي فاي', ?, ?, ?, ?, ?, 'ناجحة', ?)", (acc, card["card_code"], f"{card['network_name']} - {card['tier_label']}", price, before, after, now))
        conn.commit()
        u_dict = dict(u)
        u_dict["balance"] = after
        sync_user(u_dict)
        sync_tx({"account_number": acc, "provider": "كبينة WIFI", "service_type": "شراء كرت واي فاي", "target": card["card_code"], "package_or_bill": f"{card['network_name']} - {card['tier_label']}", "amount": price, "balance_before": before, "balance_after": after, "status": "ناجحة", "created_at": now})
    return jsonify({"card_code": card["card_code"], "tier_label": card["tier_label"], "price": price, "balance_after": after})


@app.get("/admin/users")
def admin_users():
    with get_db() as conn:
        rows = conn.execute("SELECT account_number, name, phone, status, balance, created_at FROM users ORDER BY id DESC").fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@app.post("/admin/approve")
def admin_approve():
    data = request.get_json(force=True)
    acc = str(data.get("account_number", "")).strip()
    with get_db() as conn:
        u = conn.execute("SELECT account_number, name, phone, pin, status, balance, created_at FROM users WHERE account_number = ?", (acc,)).fetchone()
        if not u:
            return jsonify({"detail": "الحساب غير موجود"}), 404
        conn.execute("UPDATE users SET status = 'approved' WHERE account_number = ?", (acc,))
        conn.commit()
        u_dict = dict(u)
        u_dict["status"] = "approved"
        sync_user(u_dict)
    return jsonify({"account_number": u["account_number"], "name": u["name"], "phone": u["phone"]})


@app.post("/account/topup")
def topup():
    data = request.get_json(force=True)
    acc = str(data.get("account_number", "")).strip()
    amount = float(data.get("amount", 0) or 0)
    note = str(data.get("note", "تغذية من المدير")).strip() or "تغذية من المدير"
    if not acc or amount <= 0:
        return jsonify({"detail": "أدخل رقم الحساب ومبلغاً أكبر من صفر"}), 400
    with get_db() as conn:
        u = conn.execute("SELECT account_number, name, phone, pin, status, balance, created_at FROM users WHERE account_number = ?", (acc,)).fetchone()
        if not u:
            return jsonify({"detail": "الحساب غير موجود"}), 404
        before = u["balance"]
        after = before + amount
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE users SET balance = ? WHERE account_number = ?", (after, acc))
        conn.execute("INSERT INTO transactions (account_number, provider, service_type, target, package_or_bill, amount, balance_before, balance_after, status, created_at) VALUES (?, 'تغذية المدير', 'تغذية_حساب_عميل', ?, ?, ?, ?, ?, 'ناجحة', ?)", (acc, acc, note, amount, before, after, now))
        conn.commit()
        u_dict = dict(u)
        u_dict["balance"] = after
        sync_user(u_dict)
        sync_tx({"account_number": acc, "provider": "تغذية المدير", "service_type": "تغذية_حساب_عميل", "target": acc, "package_or_bill": note, "amount": amount, "balance_before": before, "balance_after": after, "status": "ناجحة", "created_at": now})
    return jsonify({"new_balance": after})


@app.post("/operations/execute")
def execute_op():
    data = request.get_json(force=True)
    acc = str(data.get("account_number", "")).strip()
    provider = str(data.get("provider", "")).strip()
    service_type = str(data.get("service_type", "")).strip()
    target = str(data.get("target", "")).strip()
    pkg = str(data.get("package_or_bill", "")).strip()
    amount = float(data.get("amount", 0) or 0)
    if not target or amount <= 0:
        return jsonify({"detail": "أدخل الرقم/البيان ومبلغاً أكبر من صفر"}), 400
    with get_db() as conn:
        u = conn.execute("SELECT account_number, name, phone, pin, balance, status, created_at FROM users WHERE account_number = ?", (acc,)).fetchone()
        if not u:
            return jsonify({"detail": "الحساب غير موجود"}), 404
        if u["status"] != "approved":
            return jsonify({"detail": "الحساب غير مفعّل بعد"}), 403
        before = u["balance"]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if before < amount:
            conn.execute("INSERT INTO transactions (account_number, provider, service_type, target, package_or_bill, amount, balance_before, balance_after, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'مرفوضة_رصيد_غير_كافٍ', ?)", (acc, provider, service_type, target, pkg, amount, before, before, now))
            conn.commit()
            return jsonify({"detail": "الرصيد غير كافٍ"}), 400
        after = before - amount
        conn.execute("UPDATE users SET balance = ? WHERE account_number = ?", (after, acc))
        cur = conn.execute("INSERT INTO transactions (account_number, provider, service_type, target, package_or_bill, amount, balance_before, balance_after, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ناجحة', ?)", (acc, provider, service_type, target, pkg, amount, before, after, now))
        conn.commit()
        u_dict = dict(u)
        u_dict["balance"] = after
        sync_user(u_dict)
        sync_tx({"account_number": acc, "provider": provider, "service_type": service_type, "target": target, "package_or_bill": pkg, "amount": amount, "balance_before": before, "balance_after": after, "status": "ناجحة", "created_at": now})
    return jsonify({"transaction_id": cur.lastrowid, "balance_after": after})


@app.get("/reports/<account_number>")
def reports(account_number):
    with get_db() as conn:
        rows = conn.execute("SELECT id, provider, service_type, target, package_or_bill, amount, balance_after, status, created_at FROM transactions WHERE account_number = ? ORDER BY id DESC", (account_number,)).fetchall()
    return jsonify({"transactions": [dict(r) for r in rows]})



from device_handler import devices_bp
app.register_blueprint(devices_bp)

from security_layer import install_security
install_security(app, get_db)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
