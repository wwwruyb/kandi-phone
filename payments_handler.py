from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, session
from firebase_admin import firestore
import central_db

payments_bp = Blueprint("payments", __name__)
db = central_db.db


def current_account():
    acc = session.get("account_number")
    return str(acc).strip() if acc else None


def is_admin():
    acc = current_account()
    if not acc:
        return False
    user = central_db.get_user(acc) or {}
    return (
        user.get("role") == "admin"
        or user.get("account_type") == "admin"
        or user.get("is_admin") is True
    )


@payments_bp.post("/payments/admin-topup")
def manager_direct_topup():
    if not is_admin():
        return jsonify(error="هذه العملية متاحة للمدير فقط"), 403

    data = request.get_json(silent=True) or {}
    target_account = str(data.get("account_number", "")).strip()
    note = str(data.get("note", "")).strip()[:200]

    try:
        amount = int(float(data.get("amount", 0)))
    except (TypeError, ValueError):
        return jsonify(error="مبلغ التغذية غير صحيح"), 400

    if not target_account or amount <= 0:
        return jsonify(error="أدخل رقم حساب العميل ومبلغاً صحيحاً"), 400

    admin_acc = current_account()
    if target_account == admin_acc:
        return jsonify(error="لا يمكن تغذية حساب الإدارة من هذه الشاشة"), 400

    user_ref = db.collection("users").document(target_account)
    tx_ref = db.collection("transactions").document()

    @firestore.transactional
    def run_topup(transaction):
        snap = transaction.get(user_ref)
        if not snap.exists:
            raise ValueError("حساب العميل غير موجود")

        user_data = snap.to_dict() or {}
        if (
            user_data.get("role") == "admin"
            or user_data.get("account_type") == "admin"
            or user_data.get("is_admin") is True
        ):
            raise ValueError("لا يمكن تغذية حساب إداري")

        if user_data.get("status") != "approved":
            raise ValueError("حساب العميل غير مفعّل بعد")

        before = int(float(user_data.get("balance", 0)))
        after = before + amount
        now = datetime.now(timezone.utc)

        transaction.update(user_ref, {"balance": after})
        transaction.create(tx_ref, {
            "account_number": target_account,
            "amount": amount,
            "balance_before": before,
            "balance_after": after,
            "provider": "الإدارة",
            "service_type": "admin_topup",
            "package_or_bill": note or "تغذية رصيد من الإدارة",
            "target": admin_acc,
            "status": "completed",
            "created_at": now,
        })
        return after

    try:
        new_balance = run_topup(db.transaction())
        return jsonify(
            ok=True,
            message=f"تمت تغذية الحساب {target_account} بمبلغ {amount} ريال",
            new_balance=new_balance
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        return jsonify(error="تعذرت عملية التغذية"), 500
