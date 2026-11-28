import os
import firebase_admin
from firebase_admin import credentials, firestore

def initialize_firebase():
    try:
        app = firebase_admin.get_app()
    except ValueError:
        raw = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()

        if raw:
            import json
            import base64
            try:
                data = json.loads(raw)
            except Exception:
                data = json.loads(base64.b64decode(raw).decode("utf-8"))
            cred = credentials.Certificate(data)
        else:
            key_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "serviceAccountKey.json"
            )
            cred = credentials.Certificate(key_path)

        app = firebase_admin.initialize_app(cred)

    return firestore.client(app)


db = initialize_firebase()


def get_user(account_number):
    doc = db.collection("users").document(str(account_number)).get()
    if not doc.exists:
        return None
    return doc.to_dict()


def list_users():
    customers = []
    for doc in db.collection("users").stream():
        user = doc.to_dict() or {}

        # استبعاد حسابات الإدارة من قائمة العملاء
        if (
            user.get("role") == "admin"
            or user.get("is_admin") is True
            or user.get("account_type") == "admin"
        ):
            continue

        customers.append(user)

    return customers


def get_user_transactions(account_number):
    query = (
        db.collection("transactions")
        .where("account_number", "==", str(account_number))
        .stream()
    )
    return [doc.to_dict() for doc in query]


def create_user(user_data):
    account = str(user_data.get("account_number", "")).strip()
    phone = str(user_data.get("phone", "")).strip()

    if not account or not phone:
        raise ValueError("رقم الحساب والهاتف مطلوبان")

    users = db.collection("users")

    # منع تكرار رقم الحساب
    account_ref = users.document(account)

    @firestore.transactional
    def create_in_transaction(transaction):
        existing = account_ref.get(transaction=transaction)

        if existing.exists:
            raise ValueError("رقم الحساب موجود مسبقاً")

        phone_docs = list(
            users.where("phone", "==", phone).limit(1).stream()
        )

        if phone_docs:
            raise ValueError("رقم الهاتف مسجل مسبقاً")

        transaction.set(account_ref, user_data)

    transaction = db.transaction()
    create_in_transaction(transaction)

    return True


def update_user_profile(account_number, name=None):
    account = str(account_number).strip()
    if not account:
        raise ValueError("رقم الحساب غير صحيح")

    updates = {}
    if name is not None:
        name = str(name).strip()
        if not name:
            raise ValueError("الاسم غير صحيح")
        updates["name"] = name

    if not updates:
        return False

    ref = db.collection("users").document(account)

    @firestore.transactional
    def update_in_transaction(transaction):
        snapshot = ref.get(transaction=transaction)
        if not snapshot.exists:
            raise ValueError("الحساب غير موجود")
        transaction.update(ref, updates)

    transaction = db.transaction()
    update_in_transaction(transaction)
    return True


def update_user_password(account_number, new_password_hash):
    account = str(account_number).strip()
    if not account or not new_password_hash:
        raise ValueError("بيانات كلمة المرور غير صحيحة")

    ref = db.collection("users").document(account)

    @firestore.transactional
    def update_in_transaction(transaction):
        snapshot = ref.get(transaction=transaction)
        if not snapshot.exists:
            raise ValueError("الحساب غير موجود")

        transaction.update(ref, {
            "password_hash": new_password_hash,
            "pin": firestore.DELETE_FIELD
        })

    transaction = db.transaction()
    update_in_transaction(transaction)
    return True
