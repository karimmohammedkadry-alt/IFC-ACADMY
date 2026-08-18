import io
import json
import os
import secrets
import time
from datetime import date, datetime, timedelta
from functools import wraps
from threading import Lock

from flask import Flask, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from dotenv import load_dotenv
from openpyxl import Workbook

load_dotenv()

from database import db, get_settings, set_settings, seed_admin

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
secret = os.getenv("IFC_SECRET_KEY", "")
if not secret:
    raise RuntimeError("IFC_SECRET_KEY is required in .env")
app.secret_key = secret
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

PAYMENT_METHODS = ("كاش", "محفظة إلكترونية", "انستا باي")
ALLOWED_ROLES = {"admin", "staff"}
_login_attempts = {}
_login_lock = Lock()


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_globals():
    settings = get_settings()
    return {
        "csrf_token_value": csrf_token(),
        "academy_name": settings.get("academy_name") or "IFC ACADEMY",
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "غير مصرح"}), 401
            return redirect(url_for("login_page"))
        return fn(*args, **kwargs)

    return wrapper


def csrf_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.endpoint != "login_api":
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not sent or not secrets.compare_digest(sent, session.get("csrf_token", "")):
                return jsonify({"ok": False, "error": "طلب غير صالح (CSRF)"}), 403
        return fn(*args, **kwargs)

    return wrapper


@app.before_request
def protect_mutations():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.path not in {"/login", "/api/login"}:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not sent or not secrets.compare_digest(sent, session.get("csrf_token", "")):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "طلب غير صالح (CSRF)"}), 403
            return "Forbidden", 403


def json_error(message, status=400):
    return jsonify({"ok": False, "error": message}), status


def safe_float(value, default=0.0):
    try:
        number = float(value)
        if number < 0:
            raise ValueError
        return number
    except (TypeError, ValueError):
        return default


def clean_player(row):
    row = dict(row or {})
    row["member_code"] = row.get("member_code") or row.get("code") or ""
    row["code"] = row["member_code"]
    row["group_name"] = row.get("group_name") or row.get("team_group") or row.get("group") or ""
    row["type"] = row.get("type") or row.get("membership_type") or ""
    row["payment_method"] = row.get("payment_method") or row.get("method") or ""
    row["is_active"] = bool(row.get("is_active", row.get("status", "نشط") in ("نشط", "active", "Active")))
    return row


def clean_payment(row):
    row = dict(row or {})
    row["payment_method"] = row.get("payment_method") or row.get("method") or ""
    row["method"] = row["payment_method"]
    row["player_code"] = row.get("player_code") or row.get("member_code") or ""
    return row


def add_months(d, months):
    month = d.month - 1 + months
    year = d.year + month // 12
    month = month % 12 + 1
    import calendar
    day = min(d.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def subscription_end(start_value, duration):
    try:
        start = date.fromisoformat(start_value) if start_value else date.today()
    except ValueError:
        start = date.today()
    months = {"monthly": 1, "quarterly": 3, "yearly": 12}.get(duration, 1)
    return add_months(start, months).isoformat()




def configured_payment_methods():
    try:
        raw = get_settings().get("payment_methods", list(PAYMENT_METHODS))
        if isinstance(raw, list):
            methods = raw
        else:
            try:
                methods = json.loads(raw)
            except Exception:
                methods = [x.strip() for x in str(raw).split(",") if x.strip()]
        methods = [x for x in methods if x in PAYMENT_METHODS]
        return methods or list(PAYMENT_METHODS)
    except Exception:
        return list(PAYMENT_METHODS)

def valid_national_id(value):
    return not value or (len(value) == 14 and value.isdigit())


def login_throttled(ip):
    now = time.time()
    with _login_lock:
        data = _login_attempts.get(ip, [])
        data = [x for x in data if now - x < 600]
        _login_attempts[ip] = data
        return len(data) >= 8


def record_login_failure(ip):
    with _login_lock:
        _login_attempts.setdefault(ip, []).append(time.time())


def clear_login_failures(ip):
    with _login_lock:
        _login_attempts.pop(ip, None)


def notify(title, message):
    try:
        db.table("notifications").insert({
            "title": title,
            "message": message,
            "is_read": False,
            "created_at": datetime.utcnow().isoformat() + "Z",
        }).execute()
    except Exception:
        pass


@app.get("/")
def home():
    return render_template("index.html", next_url="/dashboard" if session.get("user_id") else "/login")


@app.get("/login")
def login_page():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.post("/login")
@app.post("/api/login")
def login_api():
    data = request.get_json(silent=True) or request.form.to_dict()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    if login_throttled(ip):
        return jsonify({"success": False, "message": "محاولات دخول كثيرة. حاول بعد 10 دقائق."}), 429
    if not username or not password:
        return jsonify({"success": False, "message": "يرجى إدخال اسم المستخدم وكلمة المرور"}), 400
    try:
        rows = db.table("users").select("*").eq("username", username).limit(1).execute().data or []
        if not rows and username == "admin":
            seed_admin()
            rows = db.table("users").select("*").eq("username", username).limit(1).execute().data or []
        if not rows:
            record_login_failure(ip)
            return jsonify({"success": False, "message": "اسم المستخدم أو كلمة المرور غير صحيحة"}), 401
        user = rows[0]
        stored = user.get("password_hash") or user.get("password") or ""
        valid = False
        if stored.startswith(("pbkdf2:", "scrypt:")):
            valid = check_password_hash(stored, password)
        elif stored:
            valid = secrets.compare_digest(stored, password)
            if valid:
                try:
                    db.table("users").update({"password_hash": generate_password_hash(password), "password": None}).eq("id", user.get("id")).execute()
                except Exception:
                    pass
        if not valid:
            record_login_failure(ip)
            return jsonify({"success": False, "message": "اسم المستخدم أو كلمة المرور غير صحيحة"}), 401
        clear_login_failures(ip)
        session.clear()
        session["user_id"] = user.get("id")
        session["username"] = user.get("username")
        session["role"] = user.get("role", "admin")
        csrf_token()
        return jsonify({"success": True, "redirect": "/dashboard"})
    except Exception:
        return jsonify({"success": False, "message": "تعذر الاتصال بقاعدة البيانات"}), 503


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


@app.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.get("/players")
@login_required
def players():
    return render_template("players.html")


@app.get("/add-player")
@login_required
def add_player():
    return render_template("add-player.html")


@app.get("/player-details")
@login_required
def player_details():
    return render_template("player-details.html")


@app.get("/payments")
@login_required
def payments():
    return render_template("payments.html")


@app.get("/expenses")
@login_required
def expenses():
    return render_template("expenses.html")


@app.get("/attendance")
@login_required
def attendance():
    return render_template("attendance.html")


@app.get("/settings")
@login_required
def settings_page():
    return render_template("settings.html")


@app.get("/api/dashboard/stats")
@login_required
def dashboard_stats():
    rows = db.table("players").select("id,status,archived,is_active").execute().data or []
    players = [clean_player(x) for x in rows if not x.get("archived", False)]
    active = sum(1 for p in players if p.get("is_active"))
    return jsonify({"ok": True, "total": len(players), "active": active, "inactive": len(players) - active})


@app.get("/api/players")
@login_required
def api_players():
    q = (request.args.get("q") or request.args.get("search") or "").strip().lower()
    rows = db.table("players").select("*").execute().data or []
    players = [clean_player(x) for x in rows if not x.get("archived", False)]
    if q:
        players = [p for p in players if any(q in str(p.get(k, "")).lower() for k in ("name", "member_code", "phone", "national_id"))]
    return jsonify({"ok": True, "players": players})


@app.post("/api/players")
@login_required
def api_add_player():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    national_id = (data.get("national_id") or "").strip()
    if not name:
        return json_error("اسم اللاعب مطلوب")
    if not valid_national_id(national_id):
        return json_error("الرقم القومي يجب أن يكون 14 رقمًا")
    member_code = (data.get("member_code") or data.get("code") or "").strip()
    if not member_code:
        member_code = f"IFC-{datetime.now().strftime('%y%m%d%H%M%S%f')[-10:]}"
    method = data.get("payment_method") or "كاش"
    if method not in configured_payment_methods():
        return json_error("طريقة الدفع غير مفعلة في الإعدادات")
    start_date = data.get("start_date") or date.today().isoformat()
    duration = data.get("subscription_duration") or "monthly"
    if not data.get("end_date") and duration == "monthly":
        try:
            days = int(get_settings().get("subscription_days", "30"))
            end_date = (date.fromisoformat(start_date) + timedelta(days=max(days, 1))).isoformat()
        except Exception:
            end_date = subscription_end(start_date, duration)
    else:
        end_date = data.get("end_date") or subscription_end(start_date, duration)
    amount = safe_float(data.get("price"), 0)
    payload = {
        "name": name,
        "member_code": member_code,
        "phone": (data.get("phone") or "").strip() or None,
        "national_id": national_id or None,
        "birth_date": data.get("birth_date") or None,
        "group_name": (data.get("group") or data.get("group_name") or "").strip(),
        "type": data.get("type") or data.get("membership_type") or "مشترك",
        "price": amount,
        "payment_method": method,
        "status": data.get("status") or "نشط",
        "is_active": (data.get("status") or "نشط") == "نشط",
        "start_date": start_date,
        "end_date": end_date,
        "join_date": date.today().isoformat(),
        "archived": False,
    }
    try:
        existing = db.table("players").select("id").eq("member_code", member_code).limit(1).execute().data or []
        if not existing and national_id:
            existing = db.table("players").select("id").eq("national_id", national_id).limit(1).execute().data or []
        if existing:
            return json_error("كود العضوية أو الرقم القومي مستخدم بالفعل", 409)
        res = db.table("players").insert(payload).execute()
        if not res.data:
            return json_error("تعذر إنشاء اللاعب", 500)
        player = clean_player(res.data[0])
        if amount > 0:
            invoice = f"INV-{datetime.now().strftime('%Y%m%d%H%M%S%f')[-12:]}"
            try:
                db.table("payments").insert({
                    "invoice_no": invoice,
                    "player_name": name,
                    "member_code": member_code,
                    "amount": amount,
                    "method": method,
                    "status": "مدفوع",
                    "date": date.today().isoformat(),
                }).execute()
            except Exception as payment_exc:
                try:
                    db.table("players").update({"archived": True, "status": "غير نشط", "is_active": False}).eq("id", player.get("id")).execute()
                except Exception:
                    pass
                return json_error("تم إنشاء اللاعب لكن تعذر تسجيل الدفعة، لذلك تم إيقاف اللاعب للمراجعة", 502)
        notify("لاعب جديد", f"تمت إضافة اللاعب {name} برقم {member_code}")
        return jsonify({"ok": True, "player": player}), 201
    except Exception as exc:
        return json_error("تعذر حفظ اللاعب في Supabase", 502)


@app.get("/api/players/<player_id>")
@login_required
def api_player(player_id):
    try:
        res = db.table("players").select("*").eq("id", player_id).limit(1).execute()
        if not res.data:
            return json_error("اللاعب غير موجود", 404)
        return jsonify({"ok": True, "player": clean_player(res.data[0])})
    except Exception:
        return json_error("تعذر جلب بيانات اللاعب", 502)


@app.put("/api/players/<player_id>")
@login_required
def api_update_player(player_id):
    data = request.get_json(silent=True) or {}
    national_id = (data.get("national_id") or "").strip()
    if national_id and not valid_national_id(national_id):
        return json_error("الرقم القومي يجب أن يكون 14 رقمًا")
    payload = {}
    mapping = {
        "name": "name", "phone": "phone", "national_id": "national_id", "birth_date": "birth_date",
        "group": "group_name", "group_name": "group_name", "type": "type", "membership_type": "type",
        "status": "status", "price": "price", "payment_method": "payment_method", "start_date": "start_date", "end_date": "end_date"
    }
    for source, target in mapping.items():
        if source in data:
            payload[target] = data[source]
    if "price" in payload:
        payload["price"] = safe_float(payload["price"], 0)
    if "payment_method" in payload and payload["payment_method"] not in configured_payment_methods():
        return json_error("طريقة الدفع غير مفعلة في الإعدادات")
    if "status" in payload:
        payload["is_active"] = payload["status"] == "نشط"
    try:
        res = db.table("players").update(payload).eq("id", player_id).execute()
        if not res.data:
            return json_error("اللاعب غير موجود", 404)
        return jsonify({"ok": True, "player": clean_player(res.data[0])})
    except Exception:
        return json_error("تعذر تعديل اللاعب", 502)


@app.delete("/api/players/<player_id>")
@login_required
def api_archive_player(player_id):
    try:
        res = db.table("players").update({"archived": True, "status": "غير نشط", "is_active": False}).eq("id", player_id).execute()
        return jsonify({"ok": True, "player": clean_player(res.data[0]) if res.data else None})
    except Exception:
        return json_error("تعذر أرشفة اللاعب", 502)


@app.get("/api/payments")
@login_required
def api_payments():
    q = (request.args.get("q") or request.args.get("search") or "").strip().lower()
    method = request.args.get("method") or ""
    day = request.args.get("date") or ""
    rows = db.table("payments").select("*").order("date", desc=True).execute().data or []
    out = [clean_payment(x) for x in rows]
    if q:
        out = [p for p in out if any(q in str(p.get(k, "")).lower() for k in ("player_name", "player_code", "member_code", "invoice_no"))]
    if method:
        out = [p for p in out if p.get("payment_method") == method]
    if day:
        out = [p for p in out if str(p.get("date", ""))[:10] == day]
    total = sum(safe_float(p.get("amount"), 0) for p in out)
    return jsonify({"ok": True, "payments": out, "total": total})


@app.post("/api/payments")
@login_required
def api_add_payment():
    data = request.get_json(silent=True) or {}
    method = data.get("payment_method") or data.get("method") or "كاش"
    if method not in configured_payment_methods():
        return json_error("طريقة الدفع غير مفعلة في الإعدادات")
    amount = safe_float(data.get("amount"), 0)
    if amount <= 0:
        return json_error("قيمة الدفع يجب أن تكون أكبر من صفر")
    player_code = (data.get("player_code") or data.get("member_code") or "").strip()
    player_name = (data.get("player_name") or "").strip()
    if not player_code:
        return json_error("رقم العضوية مطلوب")
    players = db.table("players").select("id,name,member_code").eq("member_code", player_code).limit(1).execute().data or []
    if not players:
        return json_error("اللاعب غير موجود")
    player_name = player_name or players[0].get("name")
    invoice = data.get("invoice_no") or f"INV-{datetime.now().strftime('%Y%m%d%H%M%S%f')[-12:]}"
    payload = {"invoice_no": invoice, "player_name": player_name, "member_code": player_code, "amount": amount, "method": method, "status": "مدفوع", "date": data.get("date") or date.today().isoformat()}
    try:
        res = db.table("payments").insert(payload).execute()
        notify("دفعة جديدة", f"تم تسجيل دفعة بقيمة {amount:g} جنيه للاعب {player_name}")
        return jsonify({"ok": True, "payment": clean_payment(res.data[0])}), 201
    except Exception:
        return json_error("تعذر حفظ الدفعة", 502)


@app.get("/api/expenses")
@login_required
def api_expenses():
    q = (request.args.get("q") or "").strip().lower()
    rows = db.table("expenses").select("*").order("date", desc=True).execute().data or []
    if q:
        rows = [x for x in rows if q in str(x.get("title", x.get("name", ""))).lower() or q in str(x.get("description", "")).lower()]
    total = sum(safe_float(x.get("amount"), 0) for x in rows)
    return jsonify({"ok": True, "expenses": rows, "total": total})


@app.post("/api/expenses")
@login_required
def api_add_expense():
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or data.get("name") or "").strip()
    amount = safe_float(data.get("amount"), 0)
    if not title or amount <= 0:
        return json_error("اسم المصروف والقيمة مطلوبان")
    payload = {"title": title, "amount": amount, "description": (data.get("description") or "").strip(), "date": data.get("date") or date.today().isoformat()}
    try:
        res = db.table("expenses").insert(payload).execute()
        return jsonify({"ok": True, "expense": res.data[0]}), 201
    except Exception:
        return json_error("تعذر حفظ المصروف", 502)


@app.put("/api/expenses/<expense_id>")
@login_required
def api_update_expense(expense_id):
    data = request.get_json(silent=True) or {}
    payload = {}
    if "title" in data or "name" in data:
        payload["title"] = (data.get("title") or data.get("name") or "").strip()
    if "amount" in data:
        payload["amount"] = safe_float(data.get("amount"), 0)
    if "description" in data:
        payload["description"] = (data.get("description") or "").strip()
    if "date" in data:
        payload["date"] = data.get("date")
    if not payload or ("amount" in payload and payload["amount"] <= 0):
        return json_error("بيانات المصروف غير صحيحة")
    try:
        res = db.table("expenses").update(payload).eq("id", expense_id).execute()
        return jsonify({"ok": True, "expense": res.data[0] if res.data else None})
    except Exception:
        return json_error("تعذر تعديل المصروف", 502)


@app.delete("/api/expenses/<expense_id>")
@login_required
def api_delete_expense(expense_id):
    try:
        db.table("expenses").delete().eq("id", expense_id).execute()
        return jsonify({"ok": True})
    except Exception:
        return json_error("تعذر حذف المصروف", 502)


@app.delete("/api/payments/<payment_id>")
@login_required
def api_delete_payment(payment_id):
    try:
        db.table("payments").delete().eq("id", payment_id).execute()
        return jsonify({"ok": True})
    except Exception:
        return json_error("تعذر حذف الدفعة", 502)


@app.get("/api/attendance")
@login_required
def api_attendance():
    day = request.args.get("date") or date.today().isoformat()
    search = (request.args.get("search") or request.args.get("q") or "").strip().lower()
    group = request.args.get("group") or ""
    status_filter = request.args.get("status") or ""
    players = [clean_player(x) for x in (db.table("players").select("*").execute().data or []) if not x.get("archived", False)]
    records = db.table("attendance").select("*").eq("date", day).execute().data or []
    by_player = {str(x.get("player_id")): x.get("status") for x in records}
    rows = []
    for p in players:
        if search and not any(search in str(p.get(k, "")).lower() for k in ("name", "member_code", "phone")):
            continue
        if group and p.get("group_name") != group:
            continue
        status = by_player.get(str(p.get("id")), "none")
        if status_filter and status != status_filter:
            continue
        rows.append({"id": p.get("id"), "code": p.get("member_code"), "member_code": p.get("member_code"), "name": p.get("name"), "group": p.get("group_name"), "group_name": p.get("group_name"), "status": status})
    present = sum(x["status"] == "present" for x in rows)
    absent = sum(x["status"] == "absent" for x in rows)
    return jsonify({"ok": True, "players": rows, "rows": rows, "stats": {"total": len(rows), "present": present, "absent": absent}})


@app.post("/api/attendance")
@login_required
def api_mark_attendance():
    data = request.get_json(silent=True) or {}
    status = data.get("status")
    if status not in {"present", "absent"}:
        return json_error("حالة الحضور غير صحيحة")
    player_id = data.get("player_id")
    day = data.get("date") or date.today().isoformat()
    if not player_id:
        return json_error("اللاعب مطلوب")
    try:
        existing = db.table("attendance").select("id").eq("player_id", player_id).eq("date", day).limit(1).execute().data or []
        if existing:
            res = db.table("attendance").update({"status": status}).eq("id", existing[0]["id"]).execute()
        else:
            res = db.table("attendance").insert({"player_id": player_id, "date": day, "status": status}).execute()
        return jsonify({"ok": True, "success": True, "data": res.data})
    except Exception:
        return json_error("تعذر حفظ الحضور", 502)


@app.get("/api/notifications")
@login_required
def notifications():
    try:
        rows = db.table("notifications").select("*").order("created_at", desc=True).limit(20).execute().data or []
    except Exception:
        rows = []
    return jsonify({"ok": True, "count": sum(1 for x in rows if not x.get("is_read")), "items": rows})


@app.post("/api/notifications/read-all")
@login_required
def notifications_read_all():
    try:
        db.table("notifications").update({"is_read": True}).eq("is_read", False).execute()
    except Exception:
        pass
    return jsonify({"ok": True})


@app.get("/api/settings")
@login_required
def api_get_settings():
    settings = get_settings()
    settings.setdefault("payment_methods", list(PAYMENT_METHODS))
    settings.setdefault("subscription_days", "30")
    settings.setdefault("notifications_enabled", "true")
    settings.setdefault("theme", "dark")
    return jsonify(settings)


@app.post("/api/settings")
@login_required
def api_save_settings():
    data = request.get_json(silent=True) or {}
    allowed = {"academy_name", "academy_phone", "academy_address", "monthly_fee", "language", "theme", "notifications_enabled", "subscription_days", "payment_methods"}
    values = {k: data[k] for k in allowed if k in data}
    methods = values.get("payment_methods")
    if isinstance(methods, str):
        methods = [x.strip() for x in methods.split(",") if x.strip()]
    if methods is not None:
        values["payment_methods"] = [x for x in methods if x in PAYMENT_METHODS]
    if values.get("theme") not in {None, "dark", "light"}:
        return json_error("الوضع غير صالح")
    set_settings(values)
    return jsonify({"success": True, "settings": get_settings()})


@app.post("/api/settings/change-password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    current = data.get("currentPassword") or ""
    new = data.get("newPassword") or ""
    if len(new) < 6:
        return jsonify({"success": False, "message": "كلمة المرور يجب أن تكون 6 أحرف على الأقل"}), 400
    rows = db.table("users").select("*").eq("id", session["user_id"]).limit(1).execute().data or []
    if not rows:
        return jsonify({"success": False, "message": "المستخدم غير موجود"}), 404
    stored = rows[0].get("password_hash") or rows[0].get("password") or ""
    if not stored or not check_password_hash(stored, current):
        return jsonify({"success": False, "message": "كلمة المرور الحالية غير صحيحة"}), 400
    db.table("users").update({"password_hash": generate_password_hash(new), "password": None, "must_change_password": 0}).eq("id", session["user_id"]).execute()
    return jsonify({"success": True, "message": "تم تحديث كلمة المرور بنجاح"})


@app.post("/api/settings/users")
@login_required
def add_user():
    if session.get("role") != "admin":
        return jsonify({"success": False, "message": "ليس لديك صلاحية"}), 403
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = data.get("role") or "staff"
    if not username or len(password) < 6 or role not in ALLOWED_ROLES:
        return jsonify({"success": False, "message": "البيانات غير صحيحة"}), 400
    try:
        db.table("users").insert({"username": username, "password_hash": generate_password_hash(password), "password": None, "role": role, "must_change_password": 0}).execute()
        return jsonify({"success": True, "message": "تمت إضافة المستخدم بنجاح"}), 201
    except Exception:
        return jsonify({"success": False, "message": "تعذر إضافة المستخدم"}), 409


@app.get("/api/export/players.xlsx")
@login_required
def export_players():
    rows = [clean_player(x) for x in (db.table("players").select("*").execute().data or []) if not x.get("archived", False)]
    headers = ["كود العضوية", "الاسم", "الهاتف", "الرقم القومي", "تاريخ الميلاد", "المجموعة", "نوع العضوية", "حالة الاشتراك", "قيمة الاشتراك", "طريقة الدفع", "بداية الاشتراك", "نهاية الاشتراك"]
    data = [[p.get("member_code"), p.get("name"), p.get("phone"), p.get("national_id"), p.get("birth_date"), p.get("group_name"), p.get("type"), p.get("status"), p.get("price"), p.get("payment_method"), p.get("start_date"), p.get("end_date")] for p in rows]
    return excel_file("اللاعبين", headers, data)


@app.get("/api/export/payments.xlsx")
@login_required
def export_payments():
    rows = [clean_payment(x) for x in (db.table("payments").select("*").order("date", desc=True).execute().data or [])]
    headers = ["رقم الفاتورة", "اسم اللاعب", "كود العضوية", "المبلغ", "طريقة الدفع", "الحالة", "التاريخ"]
    data = [[p.get("invoice_no"), p.get("player_name"), p.get("player_code"), p.get("amount"), p.get("payment_method"), p.get("status"), p.get("date")] for p in rows]
    return excel_file("المدفوعات", headers, data)


@app.get("/api/export/attendance.xlsx")
@login_required
def export_attendance():
    day = request.args.get("date") or date.today().isoformat()
    group = request.args.get("group") or ""
    search = request.args.get("search") or ""
    status_filter = request.args.get("status") or ""
    players = [clean_player(x) for x in (db.table("players").select("*").execute().data or []) if not x.get("archived", False)]
    records = db.table("attendance").select("*").eq("date", day).execute().data or []
    by_player = {str(x.get("player_id")): x.get("status") for x in records}
    data = []
    for p in players:
        if group and p.get("group_name") != group: continue
        if search and not any(search.lower() in str(p.get(k, "")).lower() for k in ("name", "member_code", "phone")): continue
        state = by_player.get(str(p.get("id")), "none")
        if status_filter and state != status_filter: continue
        data.append({"member_code":p.get("member_code"),"name":p.get("name"),"group_name":p.get("group_name"),"status":state})
    headers = ["كود العضوية", "اسم اللاعب", "المجموعة", "الحالة", "التاريخ"]
    data_rows = [[p.get("member_code"), p.get("name"), p.get("group_name"), {"present": "حاضر", "absent": "غائب", "none": "لم يسجل"}.get(p.get("status"), p.get("status")), day] for p in data]
    return excel_file("الحضور والغياب", headers, data_rows)


@app.get("/api/settings/backup")
@login_required
def backup():
    result = {}
    for table in ("players", "payments", "expenses", "attendance", "settings", "notifications"):
        try:
            result[table] = db.table(table).select("*").execute().data or []
        except Exception:
            result[table] = []
    payload = json.dumps({"created_at": datetime.utcnow().isoformat() + "Z", "data": result}, ensure_ascii=False, indent=2).encode("utf-8")
    return send_file(io.BytesIO(payload), as_attachment=True, download_name=f"IFC_ACADEMY_BACKUP_{date.today().isoformat()}.json", mimetype="application/json; charset=utf-8")


def excel_file(sheet_name, headers, rows):
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name[:31]
    ws.append(headers)
    for row in rows:
        ws.append(row)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for column in ws.columns:
        max_len = max(len(str(cell.value or "")) for cell in column)
        ws.column_dimensions[column[0].column_letter].width = min(max(max_len + 2, 12), 32)
    mem = io.BytesIO()
    wb.save(mem)
    mem.seek(0)
    return send_file(mem, as_attachment=True, download_name=f"IFC_ACADEMY_{sheet_name}.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.get("/api/health")
def health():
    try:
        db.table("settings").select("key").limit(1).execute()
        return jsonify({"ok": True, "database": "supabase"})
    except Exception:
        return jsonify({"ok": False, "database": "supabase"}), 503


if __name__ == "__main__":
    seed_admin()
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)