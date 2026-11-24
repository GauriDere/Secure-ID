import jwt
import hashlib
import os
from datetime import datetime, timedelta
from functools import wraps
from flask import Blueprint, request, jsonify
from config import Config
from database import query_one, execute_insert
from services.audit_service import log_audit

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

def hash_password(password, salt=None):
    if not salt:
        salt = os.urandom(16).hex()
    pwd_hash = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return f"{salt}${pwd_hash}"

def verify_password(password, stored_hash):
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, pwd_hash = stored_hash.split("$", 1)
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest() == pwd_hash

def generate_jwt(user):
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "exp": datetime.utcnow() + timedelta(hours=Config.JWT_EXPIRATION_HOURS)
    }
    return jwt.encode(payload, Config.SECRET_KEY, algorithm="HS256")

def require_auth(roles=None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization")
            if not auth_header or not auth_header.startswith("Bearer "):
                return jsonify({"error": "Missing or invalid authorization header"}), 401
            
            token = auth_header.split(" ")[1]
            try:
                payload = jwt.decode(token, Config.SECRET_KEY, algorithms=["HS256"])
                request.current_user = payload
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401
                
            if roles and payload.get("role") not in roles:
                return jsonify({"error": "Insufficient permissions for this resource"}), 403
                
            return f(*args, **kwargs)
        return wrapper
    return decorator

@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    
    if not username or not password:
        return jsonify({"error": "Username/email and password required"}), 400
        
    user = query_one("SELECT * FROM system_users WHERE username = ? OR email = ?", (username, username))
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401
        
    token = generate_jwt(user)
    
    # Audit successful login
    log_audit(
        actor_id=user["id"],
        actor_name=user["username"],
        action="SYSTEM_LOGIN",
        target_entity="SystemUser",
        target_id=user["id"],
        target_name=user["username"],
        details=f"Successful console authentication for role: {user['role']}"
    )
    
    return jsonify({
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"]
        }
    })

@auth_bp.route("/me", methods=["GET"])
@require_auth()
def get_current_user():
    return jsonify({"user": request.current_user})
