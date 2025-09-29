# models.py
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(200), unique=True, nullable=False)
    password = db.Column(db.String(256), nullable=False)
    pubkey_jwk = db.Column(db.Text, nullable=True)  # store user's public key (JWK) as text
    is_admin = db.Column(db.Boolean, default=False)

class Group(db.Model):
    __tablename__ = "groups"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), unique=True, nullable=False)
    owner = db.Column(db.String(80), nullable=False)

class GroupMember(db.Model):
    __tablename__ = "group_members"
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("groups.id", ondelete="CASCADE"))
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"))

class Message(db.Model):
    __tablename__ = "messages"
    id = db.Column(db.Integer, primary_key=True)
    sender = db.Column(db.String(80), nullable=False)
    # ciphertext is base64 of AES-GCM encrypted message
    ciphertext = db.Column(db.Text, nullable=False)
    # iv for ciphertext (base64)
    iv = db.Column(db.String(128), nullable=False)
    # enc_keys is JSON mapping recipient_username -> { "ek": base64(encrypted AES key), "iv": base64(iv_for_key_enc) }
    enc_keys = db.Column(db.JSON, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    group_id = db.Column(db.Integer, db.ForeignKey("groups.id"), nullable=True)
    pm_room = db.Column(db.String(300), nullable=True)
