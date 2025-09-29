// script.js
// Handles:
// - registration key generation (in register.html)
// - storing private key JWK in localStorage (demo only)
// - sending encrypted messages (E2EE)
// - receiving messages and decrypting if possible
// - WebSocket (Socket.IO) for signaling and message distribution
// - WebRTC mesh for calls

const socket = io();
const MY = window.MY_USERNAME || null;
if (MY) socket.emit('register_socket', { username: MY });

// Helpers for base64
function bufToB64(buf){ return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function b64ToBuf(b64){ return Uint8Array.from(atob(b64), c=>c.charCodeAt(0)); }
function strToBuf(s){ return new TextEncoder().encode(s); }
function bufToStr(buf){ return new TextDecoder().decode(buf); }

// ----- Key utilities: ECDH + AES-GCM -----
async function importPublicJwk(jwk) {
  return await window.crypto.subtle.importKey("jwk", jwk, {name:"ECDH", namedCurve:"P-256"}, true, []);
}
async function importPrivateJwk(jwk) {
  return await window.crypto.subtle.importKey("jwk", jwk, {name:"ECDH", namedCurve:"P-256"}, true, ["deriveKey","deriveBits"]);
}
async function deriveSharedKey(privateKey, publicKey) {
  // derive 256-bit key and use as AES-GCM key
  const derived = await window.crypto.subtle.deriveKey(
    {name:"ECDH", public: publicKey},
    privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt","decrypt"]
  );
  return derived;
}
async function generateAESKey() {
  return await window.crypto.subtle.generateKey({name:"AES-GCM", length:256}, true, ["encrypt","decrypt"]);
}
async function exportRawKey(key) {
  return await window.crypto.subtle.exportKey("raw", key); // ArrayBuffer
}
async function importRawAESKey(raw) {
  return await window.crypto.subtle.importKey("raw", raw, "AES-GCM", true, ["encrypt","decrypt"]);
}

// ----- Message encryption flow (hybrid) -----
// For a message:
// 1) create AES-GCM key K; encrypt plaintext with K and random iv -> ciphertext, iv
// 2) for each recipient: derive sharedKey = ECDH(senderPriv, recipientPub); use derivedKey to encrypt raw(K) (raw AES key bytes) with AES-GCM and its own iv -> encryptedKey, key_iv
// 3) send to server: ciphertext (b64), iv (b64), enc_keys mapping recipient-> { ek: b64, iv: b64 }

async function encryptMessageForRecipients(plaintext, senderPrivJwk, recipientsPubJwks, senderUsername) {
  // senderPrivJwk: JWK of sender private key (from localStorage)
  // recipientsPubJwks: object mapping username -> jwk
  const priv = await importPrivateJwk(JSON.parse(senderPrivJwk));
  // 1) create AES key and encrypt message
  const aesKey = await generateAESKey();
  const rawAes = await exportRawKey(aesKey); // ArrayBuffer
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const ctBuf = await window.crypto.subtle.encrypt({name:"AES-GCM", iv: iv}, aesKey, strToBuf(plaintext));
  // 2) for each recipient
  const enc_keys = {};
  for (const [rname, rjwk] of Object.entries(recipientsPubJwks)) {
    try{
      const pub = await importPublicJwk(JSON.parse(rjwk));
      const derived = await deriveSharedKey(priv, pub);
      // Import the raw AES key as raw, then encrypt rawAes with derived
      // We will use derived (AES-GCM) to encrypt rawAes
      const key_iv = window.crypto.getRandomValues(new Uint8Array(12));
      const encRaw = await window.crypto.subtle.encrypt({name:"AES-GCM", iv:key_iv}, derived, rawAes);
      enc_keys[rname] = { ek: bufToB64(encRaw), iv: bufToB64(key_iv) };
    }catch(e){
      console.warn("enc error for", rname, e);
    }
  }
  // also include sender (so sender can read own message)
  // derive sender->sender: derive using sender priv and sender pub if available
  enc_keys[senderUsername] = enc_keys[senderUsername] || enc_keys[senderUsername]; // if not, it's okay

  return {
    ciphertext: bufToB64(ctBuf),
    iv: bufToB64(iv),
    enc_keys
  };
}

// ----- Message decryption for recipient -----
async function decryptMessageForMe(messageObj) {
  // messageObj: {ciphertext, iv, enc_keys: {username:{ek, iv}}}
  const myJwkStr = localStorage.getItem("salamchat_privkey_jwk");
  if (!myJwkStr) throw new Error("no local private key");
  const enc = messageObj.enc_keys && messageObj.enc_keys[MY];
  if (!enc) throw new Error("no encrypted key for me");
  const ek_b64 = enc.ek;
  const key_iv_b64 = enc.iv;
  // Need sender's public key to derive shared key
  // We'll fetch sender public key from server if necessary
  const sender = messageObj.sender;
  const senderPubResp = await fetch(`/get_pubkey/${encodeURIComponent(sender)}`).then(r=>r.json());
  if (!senderPubResp.ok) throw new Error("cannot fetch sender pubkey");
  const senderPubJwk = senderPubResp.jwk;
  // import keys
  const priv = await importPrivateJwk(JSON.parse(myJwkStr));
  const pub = await importPublicJwk(JSON.parse(senderPubJwk));
  const derived = await deriveSharedKey(priv, pub);
  // decrypt ek_b64 with derived
  const ek_buf = b64ToBuf(ek_b64);
  const key_iv = b64ToBuf(key_iv_b64);
  let rawAes;
  try{
    rawAes = await window.crypto.subtle.decrypt({name:"AES-GCM", iv:key_iv}, derived, ek_buf);
  }catch(e){
    throw new Error("cannot decrypt AES key: "+e);
  }
  const aesKey = await importRawAESKey(rawAes);
  // decrypt ciphertext
  const ct = b64ToBuf(messageObj.ciphertext);
  const iv = b64ToBuf(messageObj.iv);
  let plainBuf;
  try{
    plainBuf = await window.crypto.subtle.decrypt({name:"AES-GCM", iv:iv}, aesKey, ct);
  }catch(e){
    throw new Error("cannot decrypt message: "+e);
  }
  return bufToStr(plainBuf);
}

// ----- UI & messaging -----
// Append message placeholder and decrypt on click
function appendEncryptedMessage(msg) {
  const msgs = document.getElementById('messages');
  if (!msgs) return;
  const wrapper = document.createElement('div');
  wrapper.className = 'message ' + ((msg.sender === MY) ? 'self' : 'other');
  const senderDiv = document.createElement('div'); senderDiv.className='msg-sender'; senderDiv.textContent = msg.sender;
  const textDiv = document.createElement('div'); textDiv.className='msg-text'; textDiv.textContent = "[Зашифровано] (Нажми, чтобы расшифровать)";
  const metaDiv = document.createElement('div'); metaDiv.className = 'msg-meta';
  metaDiv.dataset.cipher = msg.ciphertext;
  metaDiv.dataset.iv = msg.iv;
  metaDiv.dataset.enckeys = JSON.stringify(msg.enc_keys || {});
  metaDiv.dataset.ts = msg.timestamp;
  wrapper.appendChild(senderDiv); wrapper.appendChild(textDiv); wrapper.appendChild(metaDiv);
  textDiv.addEventListener('click', async () => {
    try{
      const mobj = {ciphertext: metaDiv.dataset.cipher, iv: metaDiv.dataset.iv, enc_keys: JSON.parse(metaDiv.dataset.enckeys), sender: msg.sender};
      const plain = await decryptMessageForMe(mobj);
      textDiv.textContent = plain;
    }catch(e){
      textDiv.textContent = "[Не удалось расшифровать: " + e.message + "]";
    }
  });
  msgs.appendChild(wrapper);
  msgs.scrollTop = msgs.scrollHeight;
}

// On page load, render server-written history placeholders and attach decrypt click
(function renderServerHistory(){
  document.querySelectorAll('.msg-meta').forEach(meta => {
    const parent = meta.parentElement;
    parent.querySelector('.msg-text').addEventListener('click', async function(){
      const msg = {
        sender: parent.querySelector('.msg-sender').textContent,
        ciphertext: meta.dataset.cipher,
        iv: meta.dataset.iv,
        enc_keys: JSON.parse(meta.dataset.enckeys || meta.dataset.enckeys || '{}'),
        timestamp: meta.dataset.ts
      };
      try{
        const plain = await decryptMessageForMe(msg);
        parent.querySelector('.msg-text').textContent = plain;
      }catch(e){
        parent.querySelector('.msg-text').textContent = "[Не удалось расшифровать]";
      }
    });
  });
})();

// send message: gather recipients' public keys, compute enc_keys and send via socket
async function sendMessage() {
  const input = document.getElementById('msg-input');
  if (!input) return;
  const text = input.value.trim();
  if (!text) return;
  // need sender private key in localStorage
  const privJwk = localStorage.getItem("salamchat_privkey_jwk");
  if (!privJwk) return alert("У вас нет локального приватного ключа. Импортируйте или зарегистрируйтесь заново.");

  // determine recipients depending on room
  const roomNameEl = document.getElementById('room-name');
  let roomText = roomNameEl.textContent.trim();
  let type, target;
  if (roomText.startsWith('#')){ type='group'; target = roomText.slice(1).trim(); }
  else if (roomText.startsWith('ЛС:')){ type='private'; target = roomText.replace('ЛС:','').trim(); }
  else { return alert('Выберите чат'); }

  // if group, fetch group members' usernames via server? We don't have a direct API, so we'll
  // collect recipients as: for group -> fetch server-side members (we'll ask /get_pubkeys with known users from sidebar)
  // Simpler: gather currently listed users in sidebar; but better: ask server for pubkeys of all users in sidebar
  // We'll take all users shown in #user-list and include group members by fetching /get_pubkeys for them.
  // For correctness, for group we will request pubkeys of all users in sidebar (server will return only present pubkeys).
  let recipients = [];
  if (type === 'private'){
    recipients = [target];
  } else {
    // group: gather group members from server via get_pubkeys of all visible users then filter by those in group?
    // Simpler: request pubkeys for all users on page and server will return pubkeys for them; sender should encrypt for those intended.
    const allUserEls = Array.from(document.querySelectorAll('#user-list li')).map(li => li.textContent.trim());
    // also include current user
    allUserEls.push(MY);
    recipients = allUserEls;
  }

  // fetch pubkeys for recipients
  const resp = await fetch('/get_pubkeys', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({users:recipients})});
  const pubmap = await resp.json(); // mapping username -> jwk
  // Ensure sender has its own pubkey JWK saved on server; if not, attempt to upload
  // compute encryption payload
  const payload = await encryptMessageForRecipients(text, privJwk, pubmap, MY);
  // send via socket
  socket.emit('send_message', {type, target, ciphertext: payload.ciphertext, iv: payload.iv, enc_keys: payload.enc_keys});
  input.value = '';
}

// socket: new_message handler
socket.on('new_message', data => {
  // data: {id, sender, ciphertext, iv, enc_keys, timestamp}
  appendEncryptedMessage(data);
});

// Group and user management helpers (use POST endpoints)
function createGroup(){
  const name = document.getElementById('new-group-name').value.trim();
  if (!name) return alert('Введите имя группы');
  fetch('/create_group', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: `name=${encodeURIComponent(name)}`})
    .then(()=>location.reload());
}
function addUserToGroup(){
  const uname = document.getElementById('user-to-add').value.trim();
  const gname = document.getElementById('group-to-add').value.trim();
  if (!uname || !gname) return alert('Введите имя и группу');
  fetch('/add_user_to_group', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: `group=${encodeURIComponent(gname)}&username=${encodeURIComponent(uname)}`})
    .then(()=>location.reload());
}
function openGroup(name){ location.href = `/group/${encodeURIComponent(name)}`; }
function openPrivate(user){ location.href = `/private/${encodeURIComponent(user)}`; }

// ----- WebRTC signalling & mesh simplified -----
const pcs = {}; // peer -> RTCPeerConnection
const remoteEls = {};
let localStream = null;
const STUN_SERVERS = {iceServers:[{urls:"stun:stun.l.google.com:19302"}]};

socket.on('webrtc:offer_request', async data => {
  const caller = data.from;
  const wantVideo = data.video;
  // prepare local stream
  try {
    localStream = await navigator.mediaDevices.getUserMedia({audio:true, video:wantVideo});
    document.getElementById('localVideo').srcObject = localStream;
  } catch(e){
    alert('Доступ к микрофону/камере отклонён');
    return;
  }
  // create pc
  const pc = new RTCPeerConnection(STUN_SERVERS);
  pcs[caller] = pc;
  pc.onicecandidate = e => { if (e.candidate) socket.emit('webrtc:ice', {to: caller, from: MY, candidate: e.candidate}); };
  pc.ontrack = e => attachRemoteStream(caller, e.streams[0]);
  localStream.getTracks().forEach(t => pc.addTrack(t, localStream));
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  socket.emit('webrtc:offer', {to: caller, from: MY, sdp: pc.localDescription});
});

socket.on('webrtc:offer', async data => {
  const from = data.from;
  const sdp = data.sdp;
  if (!pcs[from]) {
    const pc = new RTCPeerConnection(STUN_SERVERS);
    pcs[from] = pc;
    pc.onicecandidate = e => { if (e.candidate) socket.emit('webrtc:ice', {to: from, from: MY, candidate: e.candidate}); };
    pc.ontrack = e => attachRemoteStream(from, e.streams[0]);
    try {
      localStream = localStream || await navigator.mediaDevices.getUserMedia({audio:true, video:true});
      document.getElementById('localVideo').srcObject = localStream;
      localStream.getTracks().forEach(t => pc.addTrack(t, localStream));
    } catch(e){}
  }
  const pc = pcs[from];
  await pc.setRemoteDescription(new RTCSessionDescription(sdp));
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  socket.emit('webrtc:answer', {to: from, from: MY, sdp: pc.localDescription});
});

socket.on('webrtc:answer', async data => {
  const from = data.from; const sdp = data.sdp;
  const pc = pcs[from];
  if (pc) await pc.setRemoteDescription(new RTCSessionDescription(sdp));
});

socket.on('webrtc:ice', async data => {
  const from = data.from; const candidate = data.candidate;
  const pc = pcs[from];
  if (pc && candidate) {
    try { await pc.addIceCandidate(new RTCIceCandidate(candidate)); } catch(e){ console.warn(e); }
  }
});

function attachRemoteStream(peer, stream){
  let el = remoteEls[peer];
  if (!el){
    el = document.createElement('video');
    el.autoplay = true; el.playsInline = true;
    remoteEls[peer] = el;
    document.getElementById('remoteVideos').appendChild(el);
  }
  el.srcObject = stream;
}

function startCall(video=false){
  const rn = document.getElementById('room-name').textContent.trim();
  let room_type, target;
  if (rn.startsWith('#')){ room_type='group'; target = rn.slice(1).trim(); }
  else if (rn.startsWith('ЛС:')){ room_type='private'; target = rn.replace('ЛС:','').trim(); }
  else { return alert('Выберите чат'); }
  socket.emit('webrtc:call', {room_type, target, from: MY, video});
}

document.getElementById('callBtn')?.addEventListener('click', ()=>startCall(false));
document.getElementById('videoCallBtn')?.addEventListener('click', ()=>startCall(true));
