
import os
import secrets
from functools import wraps
from flask import request, jsonify, session, make_response

def install_security(app, get_db):

    secret_file = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        ".kandi_session_secret"
    )

    if os.path.exists(secret_file):
        with open(secret_file, "r", encoding="utf-8") as f:
            secret = f.read().strip()
        if len(secret) < 40:
            raise RuntimeError("Invalid session secret file")
    else:
        secret = secrets.token_urlsafe(64)
        fd = os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secret)

    app.secret_key = secret
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=True,
        PERMANENT_SESSION_LIFETIME=3600
    )

    original = dict(app.view_functions)

    def blocked_recharge():
        return jsonify({
            "ok": False,
            "detail": "الشحن متوقف مؤقتاً حتى إكمال ربط قاعدة البيانات والتحقق من الرصيد"
        }), 503

    def blocked_recovery():
        return jsonify({
            "ok": False,
            "detail": "استعادة الرقم السري تتم عبر الإدارة، ولا يمكن إظهار الرقم السري"
        }), 403

    def logout():
        session.clear()
        return jsonify({"ok": True, "detail": "تم تسجيل الخروج"})

    if "recover_phone" in app.view_functions:
        app.view_functions["recover_phone"] = blocked_recovery

    for endpoint, view in original.items():
        if endpoint == "static":
            continue

        if endpoint in ("home", "manifest"):
            app.view_functions[endpoint] = view
            continue

        if "recharge" in endpoint.lower() or endpoint in ("topup", "buy_wifi_card", "execute_op"):
            app.view_functions[endpoint] = blocked_recharge
            continue

        if "admin" in endpoint.lower():
            def blocked_admin():
                return jsonify({
                    "detail": "مسارات الإدارة تحتاج صلاحيات إدارية مستقلة"
                }), 403
            app.view_functions[endpoint] = blocked_admin
            continue

        if endpoint in ("login", "signup"):
            @wraps(view)
            def public_view(*args, __view=view, __endpoint=endpoint, **kwargs):
                result = __view(*args, **kwargs)

                if __endpoint == "login":
                    response = make_response(result)
                    data = response.get_json(silent=True) or {}

                    if response.status_code == 200 and data.get("account_number"):
                        session.clear()
                        session["account_number"] = str(data["account_number"])
                        session.permanent = True
                        data["authenticated"] = True
                        response.set_data(app.json.dumps(data))
                        response.content_type = "application/json"

                    return response

                return result

            app.view_functions[endpoint] = public_view
            continue

        @wraps(view)
        def protected_view(*args, __view=view, **kwargs):
            account = session.get("account_number")

            if not account:
                return jsonify({"detail": "سجل الدخول أولاً"}), 401

            try:
                import central_db
                user = central_db.get_user(account)
            except Exception:
                app.logger.exception("Firebase session verification failed")
                return jsonify({"detail": "تعذر التحقق من الحساب المركزي"}), 503

            if not user or user.get("status") != "approved":
                session.clear()
                return jsonify({"detail": "الحساب غير معتمد أو انتهت صلاحيته"}), 403

            requested_account = None

            if request.view_args:
                requested_account = request.view_args.get("account_number")

            if request.is_json:
                body = request.get_json(silent=True) or {}
                requested_account = requested_account or body.get("account_number")

            if requested_account and str(requested_account) != str(account):
                return jsonify({"detail": "غير مسموح بالوصول إلى حساب آخر"}), 403

            return __view(*args, **kwargs)

        app.view_functions[endpoint] = protected_view

    app.add_url_rule(
        "/account/logout",
        endpoint="secure_logout",
        view_func=logout,
        methods=["POST"]
    )

    print("SECURITY LAYER INSTALLED")
