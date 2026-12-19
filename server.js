// Sealed: relay server. It only ever sees ciphertext -- never plaintext or passcodes.
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Server } = require('socket.io');

const app = express();
app.set('trust proxy', 1);
app.use(helmet());                                              // secure HTTP headers + CSP
app.use(rateLimit({ windowMs: 60_000, max: 120 }));             // HTTP flood protection
app.use(express.static('public'));
app.get('/health', (_req, res) => res.send('ok'));

const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 20_000 });   // cap payload size

const rooms = new Map();            // room -> [{id, from, salt, iv, ct, ts}]
const TTL = 24 * 3600 * 1000;       // messages vanish after 24h
const MAX_PER_ROOM = 100;
const B64 = /^[A-Za-z0-9+/=]+$/;

const validRoom = r => typeof r === 'string' && /^[\w-]{3,32}$/.test(r);
const validMsg = p => p && typeof p.from === 'string' && p.from.length > 0 && p.from.length <= 24 &&
  ['salt', 'iv', 'ct'].every(k => typeof p[k] === 'string' && B64.test(p[k]) && p[k].length <= 8000);

io.on('connection', socket => {
  let room = null, windowStart = Date.now(), count = 0;

  socket.on('join', (r, ack) => {
    if (!validRoom(r) || typeof ack !== 'function') return;
    if (room) socket.leave(room);
    room = r; socket.join(r);
    const now = Date.now();
    const list = (rooms.get(r) || []).filter(m => now - m.ts < TTL);
    rooms.set(r, list);
    ack(list);
    io.to(r).emit('presence', io.sockets.adapter.rooms.get(r)?.size || 0);
  });

  socket.on('send', p => {
    if (!room || !validMsg(p)) return;
    const now = Date.now();
    if (now - windowStart > 10_000) { windowStart = now; count = 0; }
    if (++count > 10) return socket.emit('errorMsg', 'Too many messages. Wait a few seconds.');
    const msg = { id: crypto.randomUUID(), from: p.from, salt: p.salt, iv: p.iv, ct: p.ct, ts: now };
    const list = rooms.get(room) || [];
    list.push(msg);
    if (list.length > MAX_PER_ROOM) list.shift();
    rooms.set(room, list);
    io.to(room).emit('message', msg);
  });

  socket.on('burn', id => {                                     // delete a message after reading
    if (!room || typeof id !== 'string') return;
    rooms.set(room, (rooms.get(room) || []).filter(m => m.id !== id));
    io.to(room).emit('burned', id);
  });

  socket.on('disconnecting', () => {
    for (const r of socket.rooms) if (r !== socket.id)
      io.to(r).emit('presence', (io.sockets.adapter.rooms.get(r)?.size || 1) - 1);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Sealed running on http://localhost:${PORT}`));
