import hashlib
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, session
import central_db

devices_bp = Blueprint("devices", __name__)


def device_key(account, device_id):
    raw = f"{account}:{device_id}".encode()
    return hashlib.sha256(raw).hexdigest()


def check_device_login(account, device_id):
    account = str(account).strip()
    device_id = str(device_id or "").strip()

    if not device_id or len(device_id) < 16 or len(device_id) > 200:
        return False, "معرّف الجهاز غير صالح"

    db = central_db.db
    key = device_key(account, device_id)

    approved_doc = db.collection("devices").document(key).get()
    if approved_doc.exists:
        data = approved_doc.to_dict() or {}
        if data.get("status") == "approved" and str(data.get("account_number")) == account:
            return True, "الجهاز مرخص"

    # إذا لم يكن للحساب أي جهاز مرخّص مسبقاً، يُعتمد الجهاز الأول تلقائياً
    existing_devices = list(
        db.collection("devices")
        .where("account_number", "==", account)
        .limit(1)
        .stream()
    )
    if not existing_devices:
        now = datetime.now(timezone.utc).isoformat()
        db.collection("devices").document(key).set({
            "account_number": account,
            "device_id_hash": key,
            "status": "approved",
            "approved_at": now,
            "auto_first_device": True,
        })
        return True, "تم ترخيص الجهاز الأول تلقائياً"

    # إذا كان الحساب مرتبطاً بجهاز سابق، يُمنع الجوال الآخر ويُفتح طلب ترخيص
    ref = db.collection("device_requests").document(key)
    snap = ref.get()
    if not snap.exists:
        ref.set({
            "account_number": account,
            "device_id_hash": key,
            "status": "pending",
            "created_at": datetime.now(timezone.utc).isoformat(),
        })

    return False, "هذا الجهاز غير مرخص لهذا الحساب. تم إرسال طلب ترخيص إلى الإدارة."


def current_admin():
    account = session.get("account_number")
    if not account:
        return False
    user = central_db.get_user(str(account).strip()) or {}
    return (
        user.get("role") == "admin"
        or user.get("account_type") == "admin"
        or user.get("is_admin") is True
    )


@devices_bp.get("/devices/review")
def device_review_list():
    if not current_admin():
        return jsonify({"detail": "هذه الصفحة للمدير فقط"}), 403

    docs = central_db.db.collection("device_requests").where(
        "status", "==", "pending"
    ).stream()

    result = []
    for doc in docs:
        item = doc.to_dict() or {}
        result.append({
            "request_id": doc.id,
            "account_number": item.get("account_number"),
            "status": item.get("status"),
            "created_at": item.get("created_at"),
        })

    return jsonify({"requests": result})


@devices_bp.post("/devices/review/<request_id>")
def device_review(request_id):
    if not current_admin():
        return jsonify({"detail": "هذه العملية للمدير فقط"}), 403

    data = request.get_json(silent=True) or {}
    decision = data.get("decision")
    if decision not in ("approve", "reject"):
        return jsonify({"detail": "قرار غير صالح"}), 400

    db = central_db.db
    req_ref = db.collection("device_requests").document(request_id)
    snap = req_ref.get()

    if not snap.exists:
        return jsonify({"detail": "الطلب غير موجود"}), 404

    item = snap.to_dict() or {}
    if item.get("status") != "pending":
        return jsonify({"detail": "تمت مراجعة هذا الطلب مسبقاً"}), 409

    now = datetime.now(timezone.utc).isoformat()
    if decision == "approve":
        db.collection("devices").document(request_id).set({
            "account_number": item["account_number"],
            "device_id_hash": item.get("device_id_hash", request_id),
            "status": "approved",
            "approved_at": now,
        })

    req_ref.update({
        "status": "approved" if decision == "approve" else "rejected",
        "reviewed_at": now,
    })

    return jsonify({"ok": True, "status": decision})
