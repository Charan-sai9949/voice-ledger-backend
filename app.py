from flask import Flask, request, jsonify
from flask_cors import CORS
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from datetime import datetime, timedelta
from bson import ObjectId
import bcrypt
import jwt
import os
import random
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from functools import wraps

app = Flask(__name__)
CORS(app)

@app.route("/")
def home():
    return "Voice Ledger API Running Successfully!"

# ── Config ───────────────────────────────────────────────────────
MONGO_URI  = "mongodb+srv://charansaikoppisetti36_db_user:jqxd6rGyG5jJixKb@cluster0.y78e7zb.mongodb.net/voiceledger?retryWrites=true&w=majority"
JWT_SECRET = os.getenv("JWT_SECRET", "your_super_secret_key_change_this")

# Gmail SMTP config
GMAIL_USER = "charansaikoppisetti10@gmail.com"
GMAIL_PASS = "tmwn gcru rgtv bavb"

client = MongoClient(MONGO_URI)
db     = client["voiceledger"]

owners       = db["shop_owners"]
transactions = db["transactions"]
otp_store    = db["otp_store"]

owners.create_index("email", unique=True)
transactions.create_index([("shop_owner_id", 1), ("customer_name", 1)])
otp_store.create_index("expires_at", expireAfterSeconds=0)  # auto-delete expired OTPs

# ── Helpers ───────────────────────────────────────────────────────
def hash_pw(pw):
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()

def check_pw(pw, hashed):
    return bcrypt.checkpw(pw.encode(), hashed.encode())

def make_token(owner_id, email):
    return jwt.encode({
        "owner_id": str(owner_id),
        "email":    email,
        "exp":      datetime.utcnow() + timedelta(days=30)
    }, JWT_SECRET, algorithm="HS256")

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"success": False, "message": "No token"}), 401
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
            request.owner_id = payload["owner_id"]
        except jwt.ExpiredSignatureError:
            return jsonify({"success": False, "message": "Token expired"}), 401
        except Exception:
            return jsonify({"success": False, "message": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated

def today_str():
    return datetime.now().strftime("%Y-%m-%d")

def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M")

def send_otp_email(to_email, otp, owner_name):
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "Voice Ledger AI - Password Reset OTP"
        msg["From"]    = GMAIL_USER
        msg["To"]      = to_email

        html = f"""
        <html><body style="font-family:Arial,sans-serif;background:#0F0A20;padding:30px;">
          <div style="max-width:480px;margin:auto;background:#1A0F40;border-radius:16px;padding:32px;border:1px solid #2A1F60;">
            <h2 style="color:#7C3AED;margin-bottom:4px;">Voice Ledger AI</h2>
            <p style="color:#9CA3AF;font-size:13px;margin-top:0;">Password Reset Request</p>
            <hr style="border-color:#2A1F60;margin:20px 0;">
            <p style="color:#E5E7EB;">Hi <b>{owner_name}</b>,</p>
            <p style="color:#9CA3AF;">Use the OTP below to reset your password. It expires in <b>10 minutes</b>.</p>
            <div style="background:#0F0A20;border-radius:12px;padding:24px;text-align:center;margin:24px 0;border:1px solid #7C3AED44;">
              <span style="font-size:42px;font-weight:900;letter-spacing:12px;color:#7C3AED;">{otp}</span>
            </div>
            <p style="color:#6B7280;font-size:12px;">If you did not request this, ignore this email. Your password will not change.</p>
            <hr style="border-color:#2A1F60;margin:20px 0;">
            <p style="color:#4B5563;font-size:11px;text-align:center;">Voice Ledger AI · Made for Shop Owners</p>
          </div>
        </body></html>
        """
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(GMAIL_USER, GMAIL_PASS)
            server.sendmail(GMAIL_USER, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"Email error: {e}")
        return False

# ════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ════════════════════════════════════════════════════════════════

@app.route("/auth/signup", methods=["POST"])
def signup():
    d        = request.json
    required = ["name", "email", "password", "shop_name", "language"]
    if not all(k in d for k in required):
        return jsonify({"success": False, "message": "Missing fields"}), 400
    try:
        owners.insert_one({
            "name":       d["name"],
            "email":      d["email"].lower().strip(),
            "password":   hash_pw(d["password"]),
            "shop_name":  d["shop_name"],
            "language":   d["language"],
            "created_at": now_str(),
        })
        return jsonify({"success": True, "message": "Account created!"})
    except DuplicateKeyError:
        return jsonify({"success": False, "message": "Email already registered"})


@app.route("/auth/login", methods=["POST"])
def login():
    d     = request.json
    owner = owners.find_one({"email": d.get("email", "").lower().strip()})
    if not owner or not check_pw(d.get("password", ""), owner["password"]):
        return jsonify({"success": False, "message": "Invalid email or password"})
    token = make_token(owner["_id"], owner["email"])
    return jsonify({
        "success":       True,
        "token":         token,
        "shop_owner_id": str(owner["_id"]),
        "name":          owner["name"],
        "shop_name":     owner["shop_name"],
        "language":      owner["language"],
        "email":         owner["email"],
    })


@app.route("/auth/forgot-password", methods=["POST"])
def forgot_password():
    email = request.json.get("email", "").lower().strip()
    owner = owners.find_one({"email": email})
    if not owner:
        return jsonify({"success": False, "message": "No account found with this email"})

    # Generate 6-digit OTP
    otp = str(random.randint(100000, 999999))

    # Save OTP to DB (overwrite any existing)
    otp_store.delete_many({"email": email})
    otp_store.insert_one({
        "email":      email,
        "otp":        otp,
        "expires_at": datetime.utcnow() + timedelta(minutes=10),
    })

    # Send email
    sent = send_otp_email(email, otp, owner["name"])
    if not sent:
        return jsonify({"success": False, "message": "Failed to send email. Try again."})

    return jsonify({"success": True, "message": "OTP sent to your email"})


@app.route("/auth/verify-otp", methods=["POST"])
def verify_otp():
    d     = request.json
    email = d.get("email", "").lower().strip()
    otp   = d.get("otp", "").strip()

    record = otp_store.find_one({"email": email, "otp": otp})
    if not record:
        return jsonify({"success": False, "message": "Invalid OTP"})
    if datetime.utcnow() > record["expires_at"]:
        otp_store.delete_many({"email": email})
        return jsonify({"success": False, "message": "OTP expired. Request a new one."})

    return jsonify({"success": True, "message": "OTP verified"})


@app.route("/auth/reset-password", methods=["POST"])
def reset_password():
    d        = request.json
    email    = d.get("email", "").lower().strip()
    otp      = d.get("otp", "").strip()
    new_pass = d.get("new_password", "")

    if len(new_pass) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters"})

    record = otp_store.find_one({"email": email, "otp": otp})
    if not record:
        return jsonify({"success": False, "message": "Invalid or expired OTP"})
    if datetime.utcnow() > record["expires_at"]:
        otp_store.delete_many({"email": email})
        return jsonify({"success": False, "message": "OTP expired. Request a new one."})

    owners.update_one({"email": email}, {"$set": {"password": hash_pw(new_pass)}})
    otp_store.delete_many({"email": email})

    return jsonify({"success": True, "message": "Password reset successfully!"})


@app.route("/auth/delete-account", methods=["DELETE"])
@require_auth
def delete_account():
    owner_id = request.owner_id
    transactions.delete_many({"shop_owner_id": owner_id})
    result = owners.delete_one({"_id": ObjectId(owner_id)})
    if result.deleted_count == 0:
        return jsonify({"success": False, "message": "Account not found"}), 404
    return jsonify({"success": True, "message": "Account permanently deleted"})

# ════════════════════════════════════════════════════════════════
# TRANSACTION ROUTES
# ════════════════════════════════════════════════════════════════

@app.route("/transaction/add", methods=["POST"])
@require_auth
def add_transaction():
    d = request.json
    if not d.get("customer_name") or not d.get("amount"):
        return jsonify({"success": False, "message": "Missing fields"})
    transactions.insert_one({
        "shop_owner_id": request.owner_id,
        "customer_name": d["customer_name"].strip(),
        "amount":        float(d["amount"]),
        "type":          d.get("type", "due"),
        "date":          now_str(),
        "created_at":    datetime.now(),
    })
    return jsonify({"success": True, "message": "Saved"})


@app.route("/transaction/update/<transaction_id>", methods=["PUT"])
@require_auth
def update_transaction(transaction_id):
    d = request.json
    if not d.get("customer_name") or not d.get("amount"):
        return jsonify({"success": False, "message": "Missing fields"})
    try:
        obj_id = ObjectId(transaction_id)
    except Exception:
        return jsonify({"success": False, "message": "Invalid transaction ID"}), 400

    existing = transactions.find_one({"_id": obj_id, "shop_owner_id": request.owner_id})
    if not existing:
        return jsonify({"success": False, "message": "Transaction not found"}), 404

    transactions.update_one(
        {"_id": obj_id},
        {"$set": {
            "customer_name": d["customer_name"].strip(),
            "amount":        float(d["amount"]),
            "type":          d.get("type", existing["type"]),
            "updated_at":    now_str(),
        }}
    )
    return jsonify({"success": True, "message": "Updated"})


@app.route("/transaction/delete/<transaction_id>", methods=["DELETE"])
@require_auth
def delete_transaction(transaction_id):
    try:
        obj_id = ObjectId(transaction_id)
    except Exception:
        return jsonify({"success": False, "message": "Invalid transaction ID"}), 400

    existing = transactions.find_one({"_id": obj_id, "shop_owner_id": request.owner_id})
    if not existing:
        return jsonify({"success": False, "message": "Transaction not found"}), 404

    transactions.delete_one({"_id": obj_id})
    return jsonify({"success": True, "message": "Deleted"})

# ════════════════════════════════════════════════════════════════
# CUSTOMER ROUTES
# ════════════════════════════════════════════════════════════════

@app.route("/customer/balance/<name>", methods=["GET"])
@require_auth
def get_balance(name):
    clean_name = name.strip()
    print("VOICE NAME:", clean_name)

    query = {
        "shop_owner_id": request.owner_id,
        "customer_name": {
            "$regex": f"^{clean_name}$",
            "$options": "i"
        }
    }

    txs = list(transactions.find(query))

    if not txs:
        print("BALANCE FOUND: customer not found")
        return jsonify({"success": False, "message": "Customer not found"}), 404

    dues     = sum(t["amount"] for t in txs if t["type"] == "due")
    payments = sum(t["amount"] for t in txs if t["type"] == "payment")
    balance  = dues - payments
    last     = max((t["date"] for t in txs), default=None)

    print("BALANCE FOUND:", balance)

    return jsonify({"success": True, "name": name, "balance": balance, "last_date": last})


@app.route("/customer/history/<name>", methods=["GET"])
@require_auth
def get_history(name):
    clean_name = name.strip()
    print("VOICE NAME:", clean_name)

    query = {
        "shop_owner_id": request.owner_id,
        "customer_name": {
            "$regex": f"^{clean_name}$",
            "$options": "i"
        }
    }

    txs = list(transactions.find(query, sort=[("created_at", -1)]))

    if not txs:
        print("BALANCE FOUND: customer not found")
        return jsonify({"success": False, "message": "Customer not found"}), 404

    dues     = sum(t["amount"] for t in txs if t["type"] == "due")
    payments = sum(t["amount"] for t in txs if t["type"] == "payment")
    balance  = dues - payments

    print("BALANCE FOUND:", balance)

    return jsonify({
        "success":      True,
        "name":         name,
        "balance":      balance,
        "transactions": [
            {
                "id":            str(t["_id"]),
                "type":          t["type"],
                "amount":        t["amount"],
                "date":          t["date"],
                "customer_name": t["customer_name"],
            }
            for t in txs
        ],
    })


@app.route("/customer/delete/<name>", methods=["DELETE"])
@require_auth
def delete_customer(name):
    clean_name = name.strip()
    print("VOICE NAME:", clean_name)

    query = {
        "shop_owner_id": request.owner_id,
        "customer_name": {
            "$regex": f"^{clean_name}$",
            "$options": "i"
        }
    }

    existing = list(transactions.find(query))
    if not existing:
        print("BALANCE FOUND: customer not found")
        return jsonify({"success": False, "message": "Customer not found"}), 404

    dues     = sum(t["amount"] for t in existing if t["type"] == "due")
    payments = sum(t["amount"] for t in existing if t["type"] == "payment")
    balance  = dues - payments
    print("BALANCE FOUND:", balance)

    result = transactions.delete_many(query)
    return jsonify({"success": True, "deleted": result.deleted_count})


@app.route("/customer/close/<name>", methods=["DELETE"])
@require_auth
def close_account(name):
    clean_name = name.strip()
    print("VOICE NAME:", clean_name)

    query = {
        "shop_owner_id": request.owner_id,
        "customer_name": {
            "$regex": f"^{clean_name}$",
            "$options": "i"
        }
    }

    existing = list(transactions.find(query))
    if not existing:
        print("BALANCE FOUND: customer not found")
        return jsonify({"success": False, "message": "Customer not found"}), 404

    dues     = sum(t["amount"] for t in existing if t["type"] == "due")
    payments = sum(t["amount"] for t in existing if t["type"] == "payment")
    balance  = dues - payments
    print("BALANCE FOUND:", balance)

    result = transactions.delete_many(query)
    return jsonify({"success": True, "deleted": result.deleted_count, "balance": balance})


@app.route("/customers", methods=["GET"])
@require_auth
def get_all_customers():
    pipeline = [
        {"$match": {"shop_owner_id": request.owner_id}},
        {"$group": {
            "_id":       "$customer_name",
            "dues":      {"$sum": {"$cond": [{"$eq": ["$type", "due"]},     "$amount", 0]}},
            "payments":  {"$sum": {"$cond": [{"$eq": ["$type", "payment"]}, "$amount", 0]}},
            "last_date": {"$max": "$date"},
        }},
        {"$project": {
            "name":      "$_id",
            "balance":   {"$subtract": ["$dues", "$payments"]},
            "last_date": 1,
        }},
        {"$sort": {"balance": -1}},
    ]
    data = list(transactions.aggregate(pipeline))
    return jsonify({
        "success":   True,
        "customers": [
            {"name": d["name"], "balance": d["balance"], "last_date": d.get("last_date")}
            for d in data
        ],
    })


@app.route("/customer/top-debtor", methods=["GET"])
@require_auth
def top_debtor():
    pipeline = [
        {"$match": {"shop_owner_id": request.owner_id}},
        {"$group": {
            "_id":      "$customer_name",
            "dues":     {"$sum": {"$cond": [{"$eq": ["$type", "due"]},     "$amount", 0]}},
            "payments": {"$sum": {"$cond": [{"$eq": ["$type", "payment"]}, "$amount", 0]}},
        }}
    ]
    customers = list(transactions.aggregate(pipeline))
    if not customers:
        return jsonify({"success": True, "empty": True, "message": "No customers found"})
    positive = [c for c in customers if c["dues"] - c["payments"] > 0]
    if not positive:
        return jsonify({"success": True, "empty": True, "message": "No outstanding dues"})
    top = max(positive, key=lambda x: x["dues"] - x["payments"])
    return jsonify({"success": True, "name": top["_id"], "balance": top["dues"] - top["payments"]})

# ════════════════════════════════════════════════════════════════
# DASHBOARD
# ════════════════════════════════════════════════════════════════

@app.route("/dashboard", methods=["GET"])
@require_auth
def dashboard():
    today     = today_str()
    txs       = list(transactions.find({"shop_owner_id": request.owner_id}))
    today_txs = [t for t in txs if t["date"].startswith(today)]
    dues      = sum(t["amount"] for t in txs if t["type"] == "due")
    payments  = sum(t["amount"] for t in txs if t["type"] == "payment")
    customers = set(t["customer_name"] for t in txs)
    recent    = sorted(txs, key=lambda t: t.get("created_at", datetime.min), reverse=True)[:5]
    return jsonify({
        "success":           True,
        "total_outstanding": dues - payments,
        "total_customers":   len(customers),
        "today_entries":     len([t for t in today_txs if t["type"] == "due"]),
        "today_collection":  sum(t["amount"] for t in today_txs if t["type"] == "payment"),
        "pending_sync":      0,
        "recent": [
            {"customer_name": t["customer_name"], "amount": t["amount"], "type": t["type"], "date": t["date"]}
            for t in recent
        ],
    })

# ════════════════════════════════════════════════════════════════
# REPORTS
# ════════════════════════════════════════════════════════════════

@app.route("/report/<period>", methods=["GET"])
@require_auth
def report(period):
    now = datetime.now()
    if period == "daily":
        since = now.strftime("%Y-%m-%d")
    elif period == "weekly":
        since = (now - timedelta(days=7)).strftime("%Y-%m-%d")
    else:
        since = (now - timedelta(days=30)).strftime("%Y-%m-%d")

    txs         = list(transactions.find(
        {"shop_owner_id": request.owner_id, "date": {"$gte": since}},
        sort=[("created_at", -1)]
    ))
    dues        = sum(t["amount"] for t in txs if t["type"] == "due")
    collections = sum(t["amount"] for t in txs if t["type"] == "payment")
    customers   = set(t["customer_name"] for t in txs)
    return jsonify({
        "success":           True,
        "period":            period,
        "total_dues":        dues,
        "total_collections": collections,
        "transaction_count": len(txs),
        "customer_count":    len(customers),
        "entries": [
            {"customer_name": t["customer_name"], "amount": t["amount"], "type": t["type"], "date": t["date"]}
            for t in txs[:30]
        ],
    })


# ════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)