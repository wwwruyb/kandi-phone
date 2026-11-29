import os
import uuid
import requests
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify
from firebase_admin import firestore

recharge_bp = Blueprint("recharge", __name__)

AGENT_API_URL = os.getenv("AGENT_API_URL", "https://example-agent-api.com/api/v1/recharge")
AGENT_API_KEY = os.getenv("AGENT_API_KEY", "REPLACE_WITH_YOUR_AGENT_KEY")
AGENT_TIMEOUT = int(os.getenv("AGENT_TIMEOUT", "20"))

DEFAULT_PRICES = {
    "topup": {
        "YOU": {
            "410": {"label": "فئة 410 (7 أيام)", "price": 496.0, "active": True},
            "830": {"label": "فئة 830 (30 يوم)", "price": 1004.0, "active": True},
            "1000": {"label": "فئة 1000 (30 يوم)", "price": 1210.0, "active": True},
            "1250": {"label": "فئة 1250 (40 يوم)", "price": 1513.0, "active": True},
            "2500": {"label": "فئة 2500 (60 يوم)", "price": 3025.0, "active": True},
            "5000": {"label": "فئة 5000 (90 يوم)", "price": 6050.0, "active": True},
            "7500": {"label": "فئة 7500 (90 يوم)", "price": 9075.0, "active": True},
        }
    },
    "package": {
        "YOU": {
            "9874": {"label": "باقة السعر الموحد فورجي ماكس 12 جيجا", "price": 9874.0, "active": True},
            "2251": {"label": "باقه السعر الموحد سمارت فورجي الاسبوعيه", "price": 2251.0, "active": True},
            "12705": {"label": "باقة السعر الموحد سمارت فورجي 15 جيجا", "price": 12705.0, "active": True},
            "2904": {"label": "باقه السعر الموحد 4 جيجا فورجي", "price": 2904.0, "active": True},
            "5445": {"label": "باقة السعر الموحد فورجي ماكس 5 جيجا", "price": 5445.0, "active": True},
            "4901": {"label": "باقة السعر الموحد مكس 1200", "price": 4901.0, "active": True},
        }
    },
}


def get_item_config(db, service_type: str, network: str, item_code: str):
    service_type = (service_type or "").strip().lower()
    network = (network or "YOU").strip().upper()
    item_code = str(item_code or "").strip()

    doc_id = f"{service_type}_{network}_{item_code}"
    fs_doc = db.collection("prices").document(doc_id).get()
    if fs_doc.exists:
        data = fs_doc.to_dict() or {}
        if data.get("active", True) and "price" in data:
            return {
                "label": data.get("label", item_code),
                "price": float(data["price"]),
                "active": True,
            }

    fallback = DEFAULT_PRICES.get(service_type, {}).get(network, {}).get(item_code)
    if fallback and fallback.get("active", True):
        return fallback
    return None


def send_to_agent(payload: dict) -> dict:
    headers = {
        "Authorization": f"Bearer {AGENT_API_KEY}",
        "Content-Type": "application/json",
    }
    try:
        resp = requests.post(
            AGENT_API_URL,
            json=payload,
            headers=headers,
            timeout=AGENT_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json() if resp.content else {}
        is_success = bool(data.get("success") or str(data.get("status", "")).lower() in ("success", "ok", "completed"))
        return {
            "ok": is_success,
            "agent_ref": data.get("reference_id") or data.get("tx_id") or "",
            "message": data.get("message") or ("تم التنفيذ" if is_success else "فشل التنفيذ من الوكيل"),
            "raw": data,
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "agent_ref": "",
            "message": f"تعذر الاتصال بالوكيل: {exc}",
            "raw": {},
        }


@recharge_bp.route("/recharge/request", methods=["POST"])
def create_recharge_request():
    db = firestore.client()
    body = request.get_json(silent=True) or request.form.to_dict() or {}

    user_id = str(body.get("user_id") or "").strip()
    phone = str(body.get("phone") or "").strip()
    service_type = str(body.get("service_type") or "topup").strip().lower()
    network = str(body.get("network") or "YOU").strip().upper()
    item_code = str(body.get("item_code") or "").strip()

    if not user_id or not phone or not item_code:
        return jsonify({"ok": False, "error": "بيانات الطلب ناقصة (user_id, phone, item_code)"}), 400

    item_cfg = get_item_config(db, service_type, network, item_code)
    if not item_cfg:
        return jsonify({"ok": False, "error": "الفئة أو الباقة غير موجودة أو غير مفعلة"}), 404

    price = float(item_cfg["price"])
    tx_id = f"TX-{uuid.uuid4().hex[:12].upper()}"
    now_iso = datetime.now(timezone.utc).isoformat()

    user_ref = db.collection("المستخدمون").document(user_id)
    tx_ref = db.collection("العمليات").document(tx_id)

    user_snap = user_ref.get()
    if not user_snap.exists:
        return jsonify({"ok": False, "error": "الحساب غير موجود"}), 404

    user_data = user_snap.to_dict() or {}
    current_balance = float(user_data.get("توازن", 0) or 0)

    if current_balance < price:
        return jsonify({
            "ok": False,
            "error": "الرصيد غير كافٍ لإتمام العملية",
            "balance": current_balance,
            "required": price,
        }), 400

    tx_ref.set({
        "tx_id": tx_id,
        "user_id": user_id,
        "phone": phone,
        "network": network,
        "service_type": service_type,
        "item_code": item_code,
        "item_label": item_cfg["label"],
        "price": price,
        "status": "pending",
        "agent_ref": "",
        "message": "قيد الإرسال للوكيل",
        "created_at": now_iso,
        "updated_at": now_iso,
    })

    agent_res = send_to_agent({
        "reference_id": tx_id,
        "phone": phone,
        "network": network,
        "service_type": service_type,
        "item_code": item_code,
        "amount": price,
    })

    if agent_res["ok"]:
        @firestore.transactional
        def deduct_balance_tx(transaction, u_ref, t_ref):
            u_doc = u_ref.get(transaction=transaction)
            u_dict = u_doc.to_dict() or {}
            bal = float(u_dict.get("توازن", 0) or 0)
            if bal < price:
                raise ValueError("INSUFFICIENT_BALANCE_DURING_TX")
            new_bal = round(bal - price, 2)
            transaction.update(u_ref, {"توازن": new_bal})
            transaction.update(t_ref, {
                "status": "success",
                "agent_ref": agent_res["agent_ref"],
                "message": agent_res["message"],
                "balance_before": bal,
                "balance_after": new_bal,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
            return new_bal

        try:
            new_balance = deduct_balance_tx(db.transaction(), user_ref, tx_ref)
            return jsonify({
                "ok": True,
                "tx_id": tx_id,
                "status": "success",
                "price": price,
                "balance": new_balance,
                "message": agent_res["message"],
            }), 200
        except ValueError:
            tx_ref.update({
                "status": "failed",
                "message": "نقص الرصيد أثناء تأكيد الخصم",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
            return jsonify({"ok": False, "tx_id": tx_id, "error": "الرصيد غير كافٍ"}), 400

    tx_ref.update({
        "status": "failed",
        "agent_ref": agent_res["agent_ref"],
        "message": agent_res["message"],
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })
    return jsonify({
        "ok": False,
        "tx_id": tx_id,
        "status": "failed",
        "price": price,
        "balance": current_balance,
        "error": agent_res["message"],
    }), 502
