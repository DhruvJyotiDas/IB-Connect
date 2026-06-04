const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const JWT_SECRET = 'ibconnect_secret_2026_dhruv';
const DB_PATH = path.join(__dirname, '../ibconnect.db');
const AVATARS_PATH = path.join(__dirname, '../uploads/avatars');

const db = new Database(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    avatar TEXT DEFAULT NULL,
    role TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS transcripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL DEFAULT 'dm',
    name TEXT,
    created_by INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS conversation_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    UNIQUE(conversation_id, user_id)
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    avatar TEXT,
    text TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

// Make first user admin
try { db.prepare("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'").run(); } catch(e) {}
const firstUser = db.prepare('SELECT id FROM users ORDER BY id ASC LIMIT 1').get();
if(firstUser) db.prepare("UPDATE users SET role='admin' WHERE id=?").run(firstUser.id);

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, AVATARS_PATH),
  filename: (req, file, cb) => { const ext = path.extname(file.originalname); cb(null, `avatar_${Date.now()}${ext}`); }
});
const upload = multer({ storage, limits:{fileSize:5*1024*1024}, fileFilter:(req,file,cb)=>{ if(file.mimetype.startsWith('image/')) cb(null,true); else cb(new Error('Images only')); } });

app.use(express.json());
app.use(cookieParser());
app.use('/avatars', express.static(AVATARS_PATH));
app.use('/js', express.static(path.join(__dirname, '../client/js')));

function auth(req, res, next) {
  const token = req.cookies?.ibtoken;
  if(!token) return res.status(401).json({ error:'Not authenticated' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error:'Invalid token' }); }
}
function adminOnly(req, res, next) {
  const user = db.prepare('SELECT role FROM users WHERE id=?').get(req.user.id);
  if(user?.role !== 'admin') return res.status(403).json({ error:'Admin only' });
  next();
}

// ── AUTH ──
app.post('/api/register', upload.single('avatar'), async (req, res) => {
  const { username, email, password } = req.body;
  if(!username||!email||!password) return res.status(400).json({ error:'All fields required' });
  if(password.length < 6) return res.status(400).json({ error:'Password min 6 chars' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const avatar = req.file ? `/avatars/${req.file.filename}` : null;
    const count = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
    const role = count === 0 ? 'admin' : 'user';
    const result = db.prepare('INSERT INTO users (username,email,password,avatar,role) VALUES (?,?,?,?,?)').run(username.trim(), email.trim().toLowerCase(), hash, avatar, role);
    const token = jwt.sign({ id:result.lastInsertRowid, username:username.trim(), email:email.trim().toLowerCase(), avatar, role }, JWT_SECRET, { expiresIn:'30d' });
    res.cookie('ibtoken', token, { httpOnly:true, maxAge:30*24*60*60*1000, sameSite:'lax' });
    res.json({ success:true, user:{ id:result.lastInsertRowid, username:username.trim(), email, avatar, role } });
  } catch(e) {
    if(e.message.includes('UNIQUE')) return res.status(400).json({ error:'Username or email already exists' });
    res.status(500).json({ error:'Server error' });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if(!username||!password) return res.status(400).json({ error:'All fields required' });
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username.trim());
  if(!user) return res.status(401).json({ error:'Invalid credentials' });
  const valid = await bcrypt.compare(password, user.password);
  if(!valid) return res.status(401).json({ error:'Invalid credentials' });
  db.prepare('UPDATE users SET last_seen=CURRENT_TIMESTAMP WHERE id=?').run(user.id);
  const token = jwt.sign({ id:user.id, username:user.username, email:user.email, avatar:user.avatar, role:user.role }, JWT_SECRET, { expiresIn:'30d' });
  res.cookie('ibtoken', token, { httpOnly:true, maxAge:30*24*60*60*1000, sameSite:'lax' });
  res.json({ success:true, user:{ id:user.id, username:user.username, email:user.email, avatar:user.avatar, role:user.role } });
});

app.post('/api/logout', (req, res) => { res.clearCookie('ibtoken'); res.json({ success:true }); });

app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT id,username,email,avatar,role,last_seen FROM users WHERE id=?').get(req.user.id);
  if(!user) return res.status(404).json({ error:'User not found' });
  res.json({ user });
});

// ── PROFILE UPDATE ──
app.put('/api/profile', auth, upload.single('avatar'), async (req, res) => {
  const { username, email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!user) return res.status(404).json({ error:'User not found' });
  const newUsername = username?.trim() || user.username;
  const newEmail = email?.trim().toLowerCase() || user.email;
  let newAvatar = user.avatar;
  if(req.file) newAvatar = `/avatars/${req.file.filename}`;
  let newHash = user.password;
  if(password && password.length >= 6) newHash = await bcrypt.hash(password, 10);
  try {
    db.prepare('UPDATE users SET username=?,email=?,password=?,avatar=? WHERE id=?').run(newUsername, newEmail, newHash, newAvatar, user.id);
    const token = jwt.sign({ id:user.id, username:newUsername, email:newEmail, avatar:newAvatar, role:user.role }, JWT_SECRET, { expiresIn:'30d' });
    res.cookie('ibtoken', token, { httpOnly:true, maxAge:30*24*60*60*1000, sameSite:'lax' });
    res.json({ success:true, user:{ id:user.id, username:newUsername, email:newEmail, avatar:newAvatar, role:user.role } });
  } catch(e) {
    if(e.message.includes('UNIQUE')) return res.status(400).json({ error:'Username or email already taken' });
    res.status(500).json({ error:'Server error' });
  }
});

// ── ADMIN ──
app.get('/api/admin/users', auth, adminOnly, (req, res) => {
  const users = db.prepare('SELECT id,username,email,avatar,role,created_at,last_seen FROM users ORDER BY created_at ASC').all();
  res.json({ users });
});

app.delete('/api/admin/users/:id', auth, adminOnly, (req, res) => {
  const id = parseInt(req.params.id);
  if(id === req.user.id) return res.status(400).json({ error:'Cannot delete yourself' });
  db.prepare('DELETE FROM users WHERE id=?').run(id);
  res.json({ success:true });
});

app.put('/api/admin/users/:id', auth, adminOnly, upload.single('avatar'), async (req, res) => {
  const id = parseInt(req.params.id);
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  if(!user) return res.status(404).json({ error:'User not found' });
  const newUsername = req.body.username?.trim() || user.username;
  const newEmail = req.body.email?.trim().toLowerCase() || user.email;
  let newAvatar = user.avatar;
  if(req.file) newAvatar = `/avatars/${req.file.filename}`;
  let newHash = user.password;
  if(req.body.password && req.body.password.length >= 6) newHash = await bcrypt.hash(req.body.password, 10);
  try {
    db.prepare('UPDATE users SET username=?,email=?,password=?,avatar=? WHERE id=?').run(newUsername, newEmail, newHash, newAvatar, id);
    res.json({ success:true });
  } catch(e) {
    if(e.message.includes('UNIQUE')) return res.status(400).json({ error:'Username or email already taken' });
    res.status(500).json({ error:'Server error' });
  }
});

app.put('/api/admin/users/:id/role', auth, adminOnly, (req, res) => {
  const { role } = req.body;
  if(!['admin','user'].includes(role)) return res.status(400).json({ error:'Invalid role' });
  db.prepare('UPDATE users SET role=? WHERE id=?').run(role, req.params.id);
  res.json({ success:true });
});

app.get('/api/users', auth, (req, res) => {
  const users = db.prepare('SELECT id,username,email,avatar,last_seen FROM users ORDER BY username ASC').all();
  res.json({ users });
});

// ── TRANSCRIPT ──
app.get('/api/transcript/:roomId/download', auth, (req, res) => {
  const rows = db.prepare('SELECT * FROM transcripts WHERE room_id=? ORDER BY created_at ASC').all(req.params.roomId);
  if(!rows.length) return res.status(404).json({ error:'No transcript found' });
  const text = rows.map(r => `[${r.created_at}] ${r.username}: ${r.text}`).join('\n');
  res.setHeader('Content-Disposition', `attachment; filename="transcript-${req.params.roomId}.txt"`);
  res.setHeader('Content-Type', 'text/plain');
  res.send(text);
});

app.post('/api/summary/:roomId', auth, async (req, res) => {
  const rows = db.prepare('SELECT * FROM transcripts WHERE room_id=? ORDER BY created_at ASC').all(req.params.roomId);
  if(!rows.length) return res.status(404).json({ error:'No transcript found' });
  const transcript = rows.map(r => `${r.username}: ${r.text}`).join('\n');
  try {
    const llamaRes = await fetch('http://localhost:8080/v1/chat/completions', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ model:'qwen', messages:[
        { role:'system', content:'You are a meeting summarizer. Be concise.' },
        { role:'user', content:`Summarize this meeting transcript in bullet points:\n\n${transcript}` }
      ], max_tokens:500, temperature:0.3 })
    });
    const data = await llamaRes.json();
    const summary = data.choices?.[0]?.message?.content || 'Summary unavailable';
    res.setHeader('Content-Disposition', `attachment; filename="summary-${req.params.roomId}.txt"`);
    res.setHeader('Content-Type', 'text/plain');
    res.send(`MEETING SUMMARY\nRoom: ${req.params.roomId}\nDate: ${new Date().toISOString()}\n\n${summary}\n\n---\nFULL TRANSCRIPT\n\n${transcript}`);
  } catch {
    res.setHeader('Content-Disposition', `attachment; filename="transcript-${req.params.roomId}.txt"`);
    res.setHeader('Content-Type', 'text/plain');
    res.send(`MEETING TRANSCRIPT\nRoom: ${req.params.roomId}\nDate: ${new Date().toISOString()}\n\n${transcript}`);
  }
});

// ── CONVERSATIONS ──
app.get('/api/conversations', auth, (req, res) => {
  const convs = db.prepare(`
    SELECT c.*, GROUP_CONCAT(u.username) as member_names, GROUP_CONCAT(u.avatar) as member_avatars,
    GROUP_CONCAT(u.id) as member_ids,
    (SELECT text FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC LIMIT 1) as last_message,
    (SELECT created_at FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC LIMIT 1) as last_message_at
    FROM conversations c
    JOIN conversation_members cm ON cm.conversation_id=c.id
    JOIN conversation_members cm2 ON cm2.conversation_id=c.id AND cm2.user_id=?
    JOIN users u ON u.id=cm.user_id
    GROUP BY c.id ORDER BY last_message_at DESC, c.created_at DESC
  `).all(req.user.id);
  res.json({ conversations: convs });
});

app.post('/api/conversations/dm', auth, (req, res) => {
  const { userId } = req.body;
  if(!userId) return res.status(400).json({ error:'userId required' });
  const existing = db.prepare(`
    SELECT c.id FROM conversations c
    JOIN conversation_members cm1 ON cm1.conversation_id=c.id AND cm1.user_id=?
    JOIN conversation_members cm2 ON cm2.conversation_id=c.id AND cm2.user_id=?
    WHERE c.type='dm'
  `).get(req.user.id, userId);
  if(existing) return res.json({ conversation:{ id:existing.id } });
  const result = db.prepare('INSERT INTO conversations (type,created_by) VALUES (?,?)').run('dm', req.user.id);
  db.prepare('INSERT INTO conversation_members (conversation_id,user_id) VALUES (?,?)').run(result.lastInsertRowid, req.user.id);
  db.prepare('INSERT INTO conversation_members (conversation_id,user_id) VALUES (?,?)').run(result.lastInsertRowid, userId);
  res.json({ conversation:{ id:result.lastInsertRowid } });
});

app.post('/api/conversations/group', auth, (req, res) => {
  const { name, userIds } = req.body;
  if(!name||!userIds?.length) return res.status(400).json({ error:'name and userIds required' });
  const result = db.prepare('INSERT INTO conversations (type,name,created_by) VALUES (?,?,?)').run('group', name, req.user.id);
  const allIds = [...new Set([req.user.id, ...userIds])];
  allIds.forEach(uid => db.prepare('INSERT OR IGNORE INTO conversation_members (conversation_id,user_id) VALUES (?,?)').run(result.lastInsertRowid, uid));
  res.json({ conversation:{ id:result.lastInsertRowid, name } });
});

app.get('/api/conversations/:id/messages', auth, (req, res) => {
  const member = db.prepare('SELECT * FROM conversation_members WHERE conversation_id=? AND user_id=?').get(req.params.id, req.user.id);
  if(!member) return res.status(403).json({ error:'Not a member' });
  const messages = db.prepare('SELECT * FROM messages WHERE conversation_id=? ORDER BY created_at ASC LIMIT 100').all(req.params.id);
  res.json({ messages });
});

// ── ROOMS (REST for admin) ──
app.get('/api/rooms', auth, (req, res) => {
  const s = {};
  for(const [id,r] of Object.entries(rooms))
    s[id] = { count:r.peers.length, names:r.peers.map(p=>p.username), ownerId:r.ownerId, lastActivity:r.lastActivity };
  res.json({ rooms: s });
});

app.delete('/api/admin/rooms/:roomId', auth, adminOnly, (req, res) => {
  const roomId = decodeURIComponent(req.params.roomId);
  if(rooms[roomId]) {
    io.to(roomId).emit('room-deleted', roomId);
    delete rooms[roomId];
    broadcastRooms();
  }
  res.json({ success:true });
});

// ── SOCKET ──
const rooms = {};
const onlineUsers = {};
const emptyRoomTimers = {};

function broadcastRooms() {
  const s = {};
  for(const [id,r] of Object.entries(rooms))
    s[id] = { count:r.peers.length, names:r.peers.map(p=>p.username), avatars:r.peers.map(p=>p.avatar), ownerId:r.ownerId };
  io.emit('rooms-update', s);
}

function broadcastPresence() {
  const users = db.prepare('SELECT id,username,email,avatar,last_seen FROM users ORDER BY username ASC').all();
  const onlineIds = new Set(Object.values(onlineUsers).map(u=>u.id));
  io.emit('users-presence', users.map(u => ({ ...u, online:onlineIds.has(u.id), lastSeen:u.last_seen })));
}

function scheduleRoomCleanup(roomId) {
  if(emptyRoomTimers[roomId]) clearTimeout(emptyRoomTimers[roomId]);
  emptyRoomTimers[roomId] = setTimeout(() => {
    if(rooms[roomId] && rooms[roomId].peers.length === 0) {
      io.to(roomId).emit('room-deleted', roomId);
      delete rooms[roomId];
      delete emptyRoomTimers[roomId];
      broadcastRooms();
      console.log(`Room ${roomId} auto-deleted after 5min empty`);
    }
  }, 5 * 60 * 1000);
}

io.use((socket, next) => {
  const token = socket.handshake.auth?.token || socket.handshake.headers?.cookie?.match(/ibtoken=([^;]+)/)?.[1];
  if(!token) return next(new Error('Not authenticated'));
  try { socket.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { next(new Error('Invalid token')); }
});

io.on('connection', (socket) => {
  const user = socket.user;
  onlineUsers[socket.id] = user;
  db.prepare('UPDATE users SET last_seen=CURRENT_TIMESTAMP WHERE id=?').run(user.id);

  const s = {};
  for(const [id,r] of Object.entries(rooms))
    s[id] = { count:r.peers.length, names:r.peers.map(p=>p.username), avatars:r.peers.map(p=>p.avatar), ownerId:r.ownerId };
  socket.emit('rooms-update', s);
  broadcastPresence();

  socket.on('join-room', ({ roomId }) => {
    if(!rooms[roomId]) rooms[roomId] = { peers:[], ownerId:user.id, lastActivity:Date.now() };

    // Cancel any cleanup timer
    if(emptyRoomTimers[roomId]) { clearTimeout(emptyRoomTimers[roomId]); delete emptyRoomTimers[roomId]; }

    // Remove stale entry for this user
    rooms[roomId].peers = rooms[roomId].peers.filter(p => p.userId !== user.id);

    if(rooms[roomId].peers.length >= 6) { socket.emit('room-full'); return; }

    const existing = rooms[roomId].peers.map(p => ({ id:p.id, username:p.username, avatar:p.avatar }));
    rooms[roomId].peers.push({ id:socket.id, userId:user.id, username:user.username, avatar:user.avatar });
    rooms[roomId].lastActivity = Date.now();
    socket.join(roomId);
    socket.roomId = roomId;

    socket.to(roomId).emit('user-joined', { id:socket.id, username:user.username, avatar:user.avatar });
    socket.emit('existing-peers', existing);
    broadcastRooms();
  });

  socket.on('delete-room', ({ roomId }) => {
    if(!rooms[roomId]) return;
    const dbUser = db.prepare('SELECT role FROM users WHERE id=?').get(user.id);
    if(rooms[roomId].ownerId !== user.id && dbUser?.role !== 'admin') return;
    io.to(roomId).emit('room-deleted', roomId);
    delete rooms[roomId];
    broadcastRooms();
  });

  socket.on('offer', ({ to, offer }) => { io.to(to).emit('offer', { from:socket.id, offer, username:user.username, avatar:user.avatar }); });
  socket.on('answer', ({ to, answer }) => { io.to(to).emit('answer', { from:socket.id, answer }); });
  socket.on('ice-candidate', ({ to, candidate }) => { io.to(to).emit('ice-candidate', { from:socket.id, candidate }); });
  socket.on('chat-message', ({ roomId, text, time }) => { socket.to(roomId).emit('chat-message', { from:socket.id, username:user.username, avatar:user.avatar, text, time }); });
  socket.on('transcript', ({ roomId, text }) => {
    if(!text?.trim()) return;
    db.prepare('INSERT INTO transcripts (room_id,user_id,username,text) VALUES (?,?,?,?)').run(roomId, user.id, user.username, text.trim());
    socket.to(roomId).emit('transcript', { from:socket.id, username:user.username, avatar:user.avatar, text:text.trim(), time:new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}) });
  });
  socket.on('emoji-reaction', ({ roomId, emoji }) => { socket.to(roomId).emit('emoji-reaction', { emoji, username:user.username }); });
  socket.on('join-conversation', (convId) => { socket.join('conv-'+convId); });
  socket.on('send-message', ({ conversationId, text }) => {
    if(!text?.trim()) return;
    const member = db.prepare('SELECT * FROM conversation_members WHERE conversation_id=? AND user_id=?').get(conversationId, user.id);
    if(!member) return;
    const result = db.prepare('INSERT INTO messages (conversation_id,user_id,username,avatar,text) VALUES (?,?,?,?,?)').run(conversationId, user.id, user.username, user.avatar, text.trim());
    const msg = { id:result.lastInsertRowid, conversation_id:conversationId, user_id:user.id, username:user.username, avatar:user.avatar, text:text.trim(), created_at:new Date().toISOString() };
    io.to('conv-'+conversationId).emit('new-message', msg);
  });

  socket.on('disconnect', () => {
    delete onlineUsers[socket.id];
    db.prepare('UPDATE users SET last_seen=CURRENT_TIMESTAMP WHERE id=?').run(user.id);
    const roomId = socket.roomId;
    if(roomId && rooms[roomId]) {
      rooms[roomId].peers = rooms[roomId].peers.filter(p=>p.id!==socket.id);
      socket.to(roomId).emit('user-left', socket.id);
      if(rooms[roomId].peers.length === 0) scheduleRoomCleanup(roomId);
      broadcastRooms();
    }
    broadcastPresence();
  });
});

app.get('/{*path}', (req, res) => {
  res.sendFile(path.join(__dirname, '../client/index.html'));
});

server.listen(3000, () => console.log('IB Connect server running on port 3000'));
