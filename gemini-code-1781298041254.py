import os
import json
import secrets
import base64
from functools import wraps
from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
DATA_FILE = "encrypted_data.json"
# CLÉ SECRÈTE POUR LE CHIFFREMENT (Doit être identique pour lire/écrire)
SECRET_ENCRYPTION_KEY = b'ma_cle_super_secrete_2026_#' 

# 1. BASE DE DONNÉES UTILISATEURS
USERS_DB = {
    "le-proprio": {"password": generate_password_hash("boss2026"), "role": "creator"},
    "admin1": {"password": generate_password_hash("admin123"), "role": "administrator"},
    "user1": {"password": generate_password_hash("azerty"), "role": "user"}
}
ACTIVE_SESSIONS = {}

# --- CHIFFREMENT ---
def xor_cipher(data_str):
    key = SECRET_ENCRYPTION_KEY
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data_str.encode())])

def save_data(data_dict):
    json_str = json.dumps(data_dict)
    encrypted = base64.b64encode(xor_cipher(json_str)).decode('utf-8')
    with open(DATA_FILE, "w") as f: f.write(encrypted)

def load_data():
    if not os.path.exists(DATA_FILE): return {}
    with open(DATA_FILE, "r") as f:
        try:
            encrypted = base64.b64decode(f.read())
            return json.loads(xor_cipher(encrypted.decode('utf-8')))
        except: return {}

# --- DÉCORATEUR AUTH ---
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if token not in ACTIVE_SESSIONS: return jsonify({"error": "Authentification requise"}), 401
        return f(ACTIVE_SESSIONS[token], *args, **kwargs)
    return decorated

# --- ROUTES ---

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    user = USERS_DB.get(data.get("username"))
    if user and check_password_hash(user["password"], data.get("password")):
        token = secrets.token_hex(32)
        ACTIVE_SESSIONS[token] = data.get("username")
        return jsonify({"token": token, "role": user["role"]})
    return jsonify({"error": "Identifiants invalides"}), 401

@app.route("/api/groups/<group_id>/channels/<ch_id>/messages", methods=["POST"])
@token_required
def add_message(current_user, group_id, ch_id):
    """Route pour envoyer un message"""
    data = load_data()
    if group_id not in data or ch_id not in data[group_id]["channels"]:
        return jsonify({"error": "Groupe ou canal introuvable"}), 404
        
    msg_text = request.json.get("message")
    
    # Ajout du badge couronne si le créateur du groupe parle
    badge = " 👑" if data[group_id]["owner"] == current_user else ""
    formatted_message = f"{current_user}{badge}: {msg_text}"
    
    data[group_id]["channels"][ch_id]["messages"].append(formatted_message)
    save_data(data)
    return jsonify({"success": True, "messages": data[group_id]["channels"][ch_id]["messages"]})

@app.route("/api/groups/<group_id>/channels/<ch_id>", methods=["GET"])
@token_required
def get_messages(current_user, group_id, ch_id):
    """Route pour lire les messages"""
    data = load_data()
    return jsonify(data.get(group_id, {}).get("channels", {}).get(ch_id, {}).get("messages", []))

if __name__ == "__main__":
    app.run(debug=True, port=5000)