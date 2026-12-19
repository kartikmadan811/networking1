const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const b2s = buf => { let s = ''; new Uint8Array(buf).forEach(b => s += String.fromCharCode(b)); return btoa(s); };
const s2b = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

// ---------- Cryptography (all client-side) ----------
async function deriveKey(code, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encrypt(text, code) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(code, salt), enc.encode(text));
  return { salt: b2s(salt), iv: b2s(iv), ct: b2s(ct) };
}
async function decrypt(m, code) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: s2b(m.iv) }, await deriveKey(code, s2b(m.salt)), s2b(m.ct));
  return dec.decode(pt);
}

// ---------- Real-time layer ----------
let socket, me = '', room = '';
const feed = $('#feed');

function render(m) {
  $('#empty').hidden = true;
  const li = document.createElement('li');
  li.className = 'env'; li.id = 'm-' + m.id;
  const seal = document.createElement('div'); seal.className = 'seal'; seal.textContent = m.from[0].toUpperCase();
  const body = document.createElement('div');
  const meta = document.createElement('div'); meta.className = 'meta';
  meta.textContent = `${m.from} \u2022 ${new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} \u2022 sealed`;
  const cipher = document.createElement('p'); cipher.className = 'cipher'; cipher.textContent = m.ct.slice(0, 48) + '\u2026';
  const row = document.createElement('div'); row.className = 'row';
  const input = document.createElement('input'); input.type = 'password'; input.placeholder = 'Enter passcode'; input.autocomplete = 'off';
  input.setAttribute('aria-label', 'Passcode for message from ' + m.from);
  const btn = document.createElement('button'); btn.textContent = 'Unseal';
  const err = document.createElement('p'); err.className = 'err'; err.setAttribute('role', 'alert');
  row.append(input, btn); body.append(meta, cipher, row, err); li.append(seal, body); feed.append(li);

  const open = async () => {
    err.textContent = ''; btn.disabled = true;
    try {
      const text = await decrypt(m, input.value);
      li.classList.add('open'); meta.textContent = `${m.from} \u2022 unsealed`;
      const p = document.createElement('p'); p.className = 'plain'; p.textContent = text;
      const burn = document.createElement('button'); burn.className = 'ghost'; burn.textContent = 'Delete for everyone';
      burn.onclick = () => socket.emit('burn', m.id);
      cipher.remove(); row.remove(); body.insertBefore(p, err); body.append(burn);
    } catch {
      err.textContent = 'That passcode did not open this message. Check it and try again.';
      btn.disabled = false;
    }
  };
  btn.onclick = open; input.onkeydown = e => { if (e.key === 'Enter') open(); };
  li.scrollIntoView({ block: 'nearest' });
}

$('#joinBtn').onclick = () => {
  me = $('#name').value.trim(); room = $('#room').value.trim();
  if (!me) return $('#joinErr').textContent = 'Enter your name.';
  if (!/^[\w-]{3,32}$/.test(room)) return $('#joinErr').textContent = 'Channel name: 3-32 letters, numbers, - or _.';
  if (!window.crypto?.subtle) return $('#joinErr').textContent = 'Encryption needs HTTPS or localhost.';
  socket = io();
  socket.on('connect', () => {
    $('#status').textContent = 'Connected';
    socket.emit('join', room, list => {
      feed.innerHTML = ''; $('#empty').hidden = list.length > 0; list.forEach(render);
      $('#join').hidden = true; $('#chat').hidden = false; $('#roomLabel').textContent = '#' + room;
    });
  });
  socket.on('disconnect', () => $('#status').textContent = 'Reconnecting\u2026');
  socket.on('message', render);
  socket.on('burned', id => { document.getElementById('m-' + id)?.remove(); $('#empty').hidden = feed.children.length > 0; });
  socket.on('presence', n => $('#presence').textContent = `${n} online`);
  socket.on('errorMsg', t => $('#sendErr').textContent = t);
};

$('#sendBtn').onclick = async () => {
  const text = $('#text').value, code = $('#code').value, err = $('#sendErr');
  err.textContent = '';
  if (!text.trim()) return err.textContent = 'Write a message first.';
  if (code.length < 6) return err.textContent = 'Use a passcode of at least 6 characters.';
  if (enc.encode(text).length > 4000) return err.textContent = 'Message is too long.';
  $('#sendBtn').disabled = true;
  try {
    const payload = await encrypt(text, code);
    socket.emit('send', { from: me, ...payload });
    $('#text').value = ''; $('#code').value = '';
  } catch { err.textContent = 'Encryption failed in this browser.'; }
  $('#sendBtn').disabled = false;
};
