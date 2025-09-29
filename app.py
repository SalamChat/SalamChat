# app.py
import eventlet
eventlet.monkey_patch()

import os
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash
from models import db, User, Group, GroupMember, Message
from config import Config

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config.from_object(Config)
app.secret_key = app.config.get("SECRET_KEY", "change_this")

db.init_app(app)
socketio = SocketIO(app, async_mode="eventlet", cors_allowed_origins="*")

with app.app_context():
    db.create_all()

def pm_room(a,b):
    A,B = sorted([a,b])
    return f"pm:{A}:{B}"

# ---------- routes ----------
@app.route("/")
def index():
    if session.get("username"):
        return redirect(url_for("chat"))
    return render_template("index.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        pubkey_jwk = request.form.get("pubkey_jwk")  # client sends public key JWK
        if not username or not email or not password:
            flash("Заполните все поля")
            return redirect(url_for("register"))
        if User.query.filter((User.username==username)|(User.email==email)).first():
            flash("Имя или Email заняты")
            return redirect(url_for("register"))
        u = User(username=username, email=email, password=generate_password_hash(password), pubkey_jwk=pubkey_jwk)
        db.session.add(u)
        db.session.commit()
        flash("Регистрация успешна")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/upload_pubkey", methods=["POST"])
def upload_pubkey():
    # optional endpoint to update user's public key (called from client after key generation)
    if not session.get("username"):
        return jsonify({"ok":False, "msg":"not logged in"}), 403
    jwk = request.json.get("jwk")
    if not jwk:
        return jsonify({"ok":False, "msg":"no jwk"}), 400
    u = User.query.filter_by(username=session["username"]).first()
    if not u:
        return jsonify({"ok":False, "msg":"user not found"}), 404
    u.pubkey_jwk = jwk
    db.session.commit()
    return jsonify({"ok":True})

@app.route("/get_pubkey/<username>")
def get_pubkey(username):
    u = User.query.filter_by(username=username).first()
    if not u or not u.pubkey_jwk:
        return jsonify({"ok":False, "msg":"not found"}), 404
    return jsonify({"ok":True, "jwk": u.pubkey_jwk})

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        login_field = (request.form.get("login") or "").strip()
        password = request.form.get("password") or ""
        u = User.query.filter((User.username==login_field)|(User.email==login_field)).first()
        if u and check_password_hash(u.password, password):
            session["username"] = u.username
            session["user_id"] = u.id
            session["is_admin"] = u.is_admin
            return redirect(url_for("chat"))
        flash("Неверный логин или пароль")
        return redirect(url_for("login"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/chat")
def chat():
    if not session.get("username"):
        return redirect(url_for("login"))
    user_id = session["user_id"]
    members = GroupMember.query.filter_by(user_id=user_id).all()
    groups = []
    for m in members:
        g = Group.query.get(m.group_id)
        if g:
            groups.append(g)
    users = User.query.order_by(User.username).all()
    return render_template("chat.html", username=session["username"], users=users, groups=groups)

@app.route("/group/<group_name>")
def open_group(group_name):
    if not session.get("username"):
        return redirect(url_for("login"))
    g = Group.query.filter_by(name=group_name).first()
    if not g:
        flash("Группа не найдена"); return redirect(url_for("chat"))
    gm = GroupMember.query.filter_by(group_id=g.id, user_id=session["user_id"]).first()
    if not gm and not session.get("is_admin"):
        flash("Вы не участник группы"); return redirect(url_for("chat"))
    members = User.query.join(GroupMember, GroupMember.user_id==User.id).filter(GroupMember.group_id==g.id).all()
    history = Message.query.filter_by(group_id=g.id).order_by(Message.timestamp.asc()).all()
    users = User.query.order_by(User.username).all()
    # history items include ciphertext and enc_keys mapping
    return render_template("chat.html", username=session["username"], users=users, groups=[g], history=history, members=members, room_type="group", target=g.name)

@app.route("/private/<other>")
def open_private(other):
    if not session.get("username"):
        return redirect(url_for("login"))
    other_user = User.query.filter_by(username=other).first()
    if not other_user:
        flash("Пользователь не найден"); return redirect(url_for("chat"))
    room = pm_room(session["username"], other)
    history = Message.query.filter_by(pm_room=room).order_by(Message.timestamp.asc()).all()
    users = User.query.order_by(User.username).all()
    return render_template("chat.html", username=session["username"], users=users, groups=[], history=history, room_type="private", target=other)

@app.route("/create_group", methods=["POST"])
def create_group():
    if not session.get("username"):
        return redirect(url_for("login"))
    name = (request.form.get("name") or "").strip()
    if not name:
        flash("Введите имя группы"); return redirect(url_for("chat"))
    if Group.query.filter_by(name=name).first():
        flash("Группа существует"); return redirect(url_for("chat"))
    g = Group(name=name, owner=session["username"])
    db.session.add(g); db.session.commit()
    # add creator
    creator = User.query.filter_by(username=session["username"]).first()
    if creator:
        gm = GroupMember(group_id=g.id, user_id=creator.id)
        db.session.add(gm); db.session.commit()
    flash("Группа создана")
    return redirect(url_for("open_group", group_name=name))

@app.route("/add_user_to_group", methods=["POST"])
def add_user_to_group():
    if not session.get("username"):
        return redirect(url_for("login"))
    group = request.form.get("group")
    username = request.form.get("username")
    g = Group.query.filter_by(name=group).first()
    user = User.query.filter_by(username=username).first()
    if not g or not user:
        flash("User or group not found"); return redirect(url_for("chat"))
    if GroupMember.query.filter_by(group_id=g.id, user_id=user.id).first():
        flash("User already in group"); return redirect(url_for("open_group", group_name=group))
    gm = GroupMember(group_id=g.id, user_id=user.id)
    db.session.add(gm); db.session.commit()
    flash("Пользователь добавлен")
    return redirect(url_for("open_group", group_name=group))

# API endpoint for retrieving public keys for multiple users
@app.route("/get_pubkeys", methods=["POST"])
def get_pubkeys():
    data = request.json or {}
    users = data.get("users", [])
    res = {}
    for u in users:
        user = User.query.filter_by(username=u).first()
        if user and user.pubkey_jwk:
            res[u] = user.pubkey_jwk
    return jsonify(res)

# ---------------- Socket.IO ----------------
from flask import request as flask_request
connected = {}  # username -> sid

@socketio.on("register_socket")
def register_socket(data):
    username = data.get("username")
    if username:
        connected[username] = flask_request.sid

@socketio.on("disconnect")
def on_disconnect():
    sid = flask_request.sid
    for u,sid2 in list(connected.items()):
        if sid2 == sid:
            connected.pop(u, None)

@socketio.on("join")
def on_join(data):
    username = session.get("username")
    if not username: return
    rtype = data.get("type"); target = data.get("target")
    if rtype == "group":
        room = f"group:{target}"
    else:
        room = pm_room(username, target)
    join_room(room)

@socketio.on("leave")
def on_leave(data):
    username = session.get("username")
    if not username: return
    rtype = data.get("type"); target = data.get("target")
    if rtype == "group":
        room = f"group:{target}"
    else:
        room = pm_room(username, target)
    leave_room(room)

# send encrypted message: server just stores ciphertext and enc_keys mapping and broadcasts to room
@socketio.on("send_message")
def on_send_message(data):
    username = session.get("username")
    if not username: return
    ciphertext = data.get("ciphertext")
    iv = data.get("iv")
    enc_keys = data.get("enc_keys")  # mapping recipient -> {ek:..., iv:...}
    rtype = data.get("type")
    target = data.get("target")
    ts = datetime.utcnow()
    if rtype == "group":
        g = Group.query.filter_by(name=target).first()
        if not g:
            emit("error", {"msg":"group not found"}); return
        m = Message(sender=username, ciphertext=ciphertext, iv=iv, enc_keys=enc_keys, timestamp=ts, group_id=g.id, pm_room=None)
        db.session.add(m); db.session.commit()
        room = f"group:{target}"
        emit("new_message", {"id":m.id, "sender":username, "ciphertext":ciphertext, "iv":iv, "enc_keys":enc_keys, "timestamp":ts.strftime("%Y-%m-%d %H:%M:%S")}, to=room, include_self=True)
    else:
        other = target
        room = pm_room(username, other)
        m = Message(sender=username, ciphertext=ciphertext, iv=iv, enc_keys=enc_keys, timestamp=ts, group_id=None, pm_room=room)
        db.session.add(m); db.session.commit()
        emit("new_message", {"id":m.id, "sender":username, "ciphertext":ciphertext, "iv":iv, "enc_keys":enc_keys, "timestamp":ts.strftime("%Y-%m-%d %H:%M:%S")}, to=room, include_self=True)

# WebRTC signaling (simple)
@socketio.on("webrtc:call")
def on_webrtc_call(data):
    room_type = data.get("room_type"); target = data.get("target"); caller = data.get("from"); video = data.get("video", False)
    recipients = []
    if room_type == "group":
        g = Group.query.filter_by(name=target).first()
        if not g: return
        members = GroupMember.query.filter_by(group_id=g.id).all()
        for m in members:
            u = User.query.get(m.user_id)
            if u and u.username != caller:
                recipients.append(u.username)
    else:
        if target != caller: recipients = [target]
    for r in recipients:
        sid = connected.get(r)
        if sid:
            emit("webrtc:offer_request", {"from": caller, "video": video, "room_type": room_type, "target": target}, room=sid)

@socketio.on("webrtc:offer")
def on_webrtc_offer(data):
    to = data.get("to"); sid = connected.get(to)
    if sid: emit("webrtc:offer", data, room=sid)

@socketio.on("webrtc:answer")
def on_webrtc_answer(data):
    to = data.get("to"); sid = connected.get(to)
    if sid: emit("webrtc:answer", data, room=sid)

@socketio.on("webrtc:ice")
def on_webrtc_ice(data):
    to = data.get("to"); sid = connected.get(to)
    if sid: emit("webrtc:ice", data, room=sid)

# run
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port)
