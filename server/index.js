const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'vaultmsg-change-this-in-production';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';
const MSG_TTL_MS = 10 * 24 * 60 * 60 * 1000;

// ── Persistent JSON store ─────────────────────────────────────────────────────
const DATA_DIR = process.env.RAILWAY_VOLUME_MOUNT_PATH
  ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'vaultmsg')
  : path.join(__dirname, '../data');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function dbPath(name) { return path.join(DATA_DIR, name + '.json'); }

function loadJSON(name, def) {
  try {
    const p = dbPath(name);
    if (!fs.existsSync(p)) return def;
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch { return def; }
}

function saveJSON(name, data) {
  try {
    const p = dbPath(name);
    const tmp = p + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data));
    fs.renameSync(tmp, p);
  } catch (e) { console.error('saveJSON error', name, e.message); }
}

// Load all data at startup
const db = {
  users: loadJSON('users', {}),         // username -> user obj
  friends: loadJSON('friends', {}),      // username -> [usernames]
  requests: loadJSON('requests', {}),    // username -> { in: [], out: [] }
  messages: loadJSON('messages', {}),    // roomId -> [msgs]
  groups: loadJSON('groups', {}),        // groupId -> group obj
  files: loadJSON('files', {}),          // fileId -> file obj
  loginHistory: loadJSON('loginHistory', {}), // username -> [entries]
};

// Save helpers
const save = {
  users: () => saveJSON('users', db.users),
  friends: () => saveJSON('friends', db.friends),
  requests: () => saveJSON('requests', db.requests),
  messages: () => saveJSON('messages', db.messages),
  groups: () => saveJSON('groups', db.groups),
  files: () => saveJSON('files', db.files),
  loginHistory: () => saveJSON('loginHistory', db.loginHistory),
};

// ── Helpers ───────────────────────────────────────────────────────────────────
function getRoomId(a, b) { return [a, b].sort().join('::'); }

function genCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'VAULT-';
  for (let i = 0; i < 4; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

function getFriends(username) {
  return db.friends[username] || [];
}

function areFriends(a, b) {
  return (db.friends[a] || []).includes(b);
}

function getRequests(username) {
  if (!db.requests[username]) db.requests[username] = { in: [], out: [] };
  return db.requests[username];
}

// Auto-delete messages older than 10 days
function purgeOldMessages() {
  const cutoff = Date.now() - MSG_TTL_MS;
  let changed = false;
  for (const roomId of Object.keys(db.messages)) {
    const before = db.messages[roomId].length;
    db.messages[roomId] = db.messages[roomId].filter(m => m.timestamp > cutoff);
    if (db.messages[roomId].length !== before) changed = true;
    if (!db.messages[roomId].length) delete db.messages[roomId];
  }
  if (changed) save.messages();
}
setInterval(purgeOldMessages, 60 * 60 * 1000);

// Runtime state
const userSockets = {};

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, '../public')));

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}
function adminMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.status(403).json({ error: 'Not admin' });
    req.admin = decoded; next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Fill in all fields' });
  if (username.length < 3) return res.status(400).json({ error: 'Username must be 3+ characters' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters' });
  const uname = username.toLowerCase();
  if (db.users[uname]) return res.status(409).json({ error: 'Username already taken' });
  const passwordHash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  let friendCode;
  const usedCodes = new Set(Object.values(db.users).map(u => u.friendCode));
  do { friendCode = genCode(); } while (usedCodes.has(friendCode));
  db.users[uname] = { id, username: uname, displayName: username, passwordHash, friendCode, approved: false, banned: false, joinedAt: Date.now() };
  save.users();
  res.json({ pending: true });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress || 'unknown';
  const user = db.users[username?.toLowerCase()];
  if (!user) return res.status(401).json({ error: 'Wrong username or password' });
  if (user.banned) return res.status(403).json({ error: 'Your account has been banned.' });
  if (!user.approved) return res.status(403).json({ error: 'Your account is pending approval.' });
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!db.loginHistory[user.username]) db.loginHistory[user.username] = [];
  db.loginHistory[user.username].unshift({ time: Date.now(), ip, success: ok });
  if (db.loginHistory[user.username].length > 20) db.loginHistory[user.username].pop();
  save.loginHistory();
  if (!ok) return res.status(401).json({ error: 'Wrong username or password' });
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.displayName || user.username, friendCode: user.friendCode });
});

// ── Admin ─────────────────────────────────────────────────────────────────────
app.post('/api/admin/login', (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid admin password' });
  const token = jwt.sign({ isAdmin: true }, JWT_SECRET, { expiresIn: '4h' });
  res.json({ token });
});

app.get('/api/admin/users', adminMiddleware, (req, res) => {
  const list = Object.values(db.users)
    .filter(u => u.approved || u.banned)
    .map(u => {
      const history = db.loginHistory[u.username] || [];
      const friends = getFriends(u.username);
      const msgCount = Object.values(db.messages)
        .reduce((acc, msgs) => acc + msgs.filter(m => m.from === u.username).length, 0);
      return {
        id: u.id, username: u.displayName || u.username, friendCode: u.friendCode,
        approved: u.approved, banned: u.banned, online: !!userSockets[u.username],
        joinedAt: u.joinedAt, friendCount: friends.length, messageCount: msgCount,
        loginHistory: history
      };
    });
  res.json(list);
});

app.get('/api/admin/pending', adminMiddleware, (req, res) => {
  const list = Object.values(db.users)
    .filter(u => !u.approved && !u.banned)
    .map(u => ({ id: u.id, username: u.displayName || u.username, joinedAt: u.joinedAt }));
  res.json(list);
});

app.post('/api/admin/approve', adminMiddleware, (req, res) => {
  const uname = req.body.username?.toLowerCase();
  const user = db.users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.approved = true;
  save.users();
  res.json({ ok: true });
});

app.post('/api/admin/reject', adminMiddleware, (req, res) => {
  const uname = req.body.username?.toLowerCase();
  if (!db.users[uname]) return res.status(404).json({ error: 'User not found' });
  delete db.users[uname];
  save.users();
  res.json({ ok: true });
});

app.post('/api/admin/ban', adminMiddleware, (req, res) => {
  const uname = req.body.username?.toLowerCase();
  const user = db.users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = true;
  save.users();
  const sock = userSockets[user.username];
  if (sock) io.to(sock).emit('banned');
  res.json({ ok: true });
});

app.post('/api/admin/unban', adminMiddleware, (req, res) => {
  const uname = req.body.username?.toLowerCase();
  const user = db.users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = false;
  save.users();
  res.json({ ok: true });
});

app.delete('/api/admin/user/:username', adminMiddleware, (req, res) => {
  const uname = req.params.username.toLowerCase();
  const user = db.users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  const sock = userSockets[user.username];
  if (sock) io.to(sock).emit('banned');
  // Remove from friends lists
  (db.friends[user.username] || []).forEach(f => {
    db.friends[f] = (db.friends[f] || []).filter(u => u !== user.username);
  });
  delete db.friends[user.username];
  delete db.requests[user.username];
  delete db.loginHistory[user.username];
  // Remove from groups
  Object.values(db.groups).forEach(g => {
    g.members = g.members.filter(m => m !== user.username);
  });
  delete db.users[uname];
  save.users(); save.friends(); save.groups();
  res.json({ ok: true });
});

app.get('/api/admin/stats', adminMiddleware, (req, res) => {
  const all = Object.values(db.users);
  res.json({
    totalUsers: all.filter(u => u.approved).length,
    pendingCount: all.filter(u => !u.approved && !u.banned).length,
    onlineUsers: Object.keys(userSockets).length,
    bannedCount: all.filter(u => u.banned).length,
    totalMessages: Object.values(db.messages).reduce((a, b) => a + b.length, 0),
    totalGroups: Object.keys(db.groups).length
  });
});

app.post('/api/admin/broadcast', adminMiddleware, (req, res) => {
  const { message } = req.body;
  if (!message?.trim()) return res.status(400).json({ error: 'No message' });
  io.emit('announcement', { text: message.trim(), timestamp: Date.now() });
  res.json({ ok: true, sent: Object.keys(userSockets).length });
});

app.get('/api/admin/groups', adminMiddleware, (req, res) => {
  const list = Object.values(db.groups).map(g => ({
    id: g.id, name: g.name, createdBy: g.createdBy, createdAt: g.createdAt,
    members: g.members,
    messageCount: (db.messages[g.id] || []).length
  }));
  res.json(list);
});

app.get('/api/admin/logs/dm', adminMiddleware, (req, res) => {
  const { a, b } = req.query;
  if (!a || !b) return res.status(400).json({ error: 'Provide ?a=user1&b=user2' });
  res.json(db.messages[getRoomId(a, b)] || []);
});

app.get('/api/admin/logs/group/:groupId', adminMiddleware, (req, res) => {
  if (!db.groups[req.params.groupId]) return res.status(404).json({ error: 'Group not found' });
  res.json(db.messages[req.params.groupId] || []);
});

// ── Friends ───────────────────────────────────────────────────────────────────
app.post('/api/friends/request', authMiddleware, (req, res) => {
  const { code } = req.body;
  const target = Object.values(db.users).find(u => u.friendCode === code?.trim().toUpperCase());
  if (!target) return res.status(404).json({ error: 'Friend code not found' });
  if (target.username === req.user.username) return res.status(400).json({ error: "That's your own code!" });
  if (!target.approved || target.banned) return res.status(404).json({ error: 'User not found' });
  if (areFriends(req.user.username, target.username)) return res.status(409).json({ error: 'Already friends!' });
  const myReqs = getRequests(req.user.username);
  if (myReqs.out.includes(target.username)) return res.status(409).json({ error: 'Request already sent!' });
  myReqs.out.push(target.username);
  getRequests(target.username).in.push(req.user.username);
  save.requests();
  const recipSock = userSockets[target.username];
  if (recipSock) io.to(recipSock).emit('friend_request', { from: req.user.username });
  res.json({ ok: true, to: target.username });
});

app.post('/api/friends/accept', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = req.user.username;
  const myReqs = getRequests(me);
  if (!myReqs.in.includes(fromUsername)) return res.status(400).json({ error: 'No pending request' });
  myReqs.in = myReqs.in.filter(u => u !== fromUsername);
  getRequests(fromUsername).out = getRequests(fromUsername).out.filter(u => u !== me);
  if (!db.friends[me]) db.friends[me] = [];
  if (!db.friends[fromUsername]) db.friends[fromUsername] = [];
  if (!db.friends[me].includes(fromUsername)) db.friends[me].push(fromUsername);
  if (!db.friends[fromUsername].includes(me)) db.friends[fromUsername].push(me);
  save.friends(); save.requests();
  const theirSock = userSockets[fromUsername];
  if (theirSock) io.to(theirSock).emit('friend_accepted', { by: me, online: !!userSockets[me] });
  res.json({ ok: true, username: fromUsername, online: !!userSockets[fromUsername] });
});

app.post('/api/friends/decline', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = req.user.username;
  getRequests(me).in = getRequests(me).in.filter(u => u !== fromUsername);
  getRequests(fromUsername).out = getRequests(fromUsername).out.filter(u => u !== me);
  save.requests();
  res.json({ ok: true });
});

app.get('/api/friends/pending', authMiddleware, (req, res) => {
  const incoming = getRequests(req.user.username).in || [];
  res.json(incoming.map(u => ({ username: u })));
});

app.get('/api/friends', authMiddleware, (req, res) => {
  const friends = getFriends(req.user.username).map(name => {
    const u = db.users[name.toLowerCase()];
    return u ? { id: u.id, username: u.displayName || u.username, online: !!userSockets[u.username] } : null;
  }).filter(Boolean);
  res.json(friends);
});

// ── Messages ──────────────────────────────────────────────────────────────────
app.get('/api/messages/:other', authMiddleware, (req, res) => {
  const roomId = getRoomId(req.user.username, req.params.other);
  const cutoff = Date.now() - MSG_TTL_MS;
  res.json((db.messages[roomId] || []).filter(m => m.timestamp > cutoff));
});

// ── Groups ────────────────────────────────────────────────────────────────────
app.post('/api/groups', authMiddleware, (req, res) => {
  const { name, members } = req.body;
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Group name must be 2+ characters' });
  const me = req.user.username;
  const allMembers = [...new Set([me, ...(members || [])])];
  for (const m of members || []) {
    if (!areFriends(me, m)) return res.status(400).json({ error: m + ' is not your friend' });
  }
  const groupId = 'grp_' + uuidv4();
  db.groups[groupId] = { id: groupId, name: name.trim(), createdBy: me, createdAt: Date.now(), members: allMembers };
  db.messages[groupId] = [];
  save.groups(); save.messages();
  allMembers.forEach(u => {
    const s = userSockets[u];
    if (s && u !== me) io.to(s).emit('group_added', { groupId, name: name.trim(), createdBy: me, members: allMembers });
  });
  res.json({ groupId, name: name.trim(), members: allMembers });
});

app.get('/api/groups', authMiddleware, (req, res) => {
  const me = req.user.username;
  const myGroups = Object.values(db.groups)
    .filter(g => g.members.includes(me))
    .map(g => ({ id: g.id, name: g.name, createdBy: g.createdBy, members: g.members }));
  res.json(myGroups);
});

app.get('/api/groups/:groupId/messages', authMiddleware, (req, res) => {
  const group = db.groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (!group.members.includes(req.user.username)) return res.status(403).json({ error: 'Not a member' });
  const cutoff = Date.now() - MSG_TTL_MS;
  res.json((db.messages[req.params.groupId] || []).filter(m => m.timestamp > cutoff));
});

app.post('/api/groups/:groupId/rename', authMiddleware, (req, res) => {
  const group = db.groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the creator can rename' });
  const { name } = req.body;
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Name must be 2+ chars' });
  group.name = name.trim();
  save.groups();
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'renamed', members: group.members });
  });
  res.json({ ok: true, name: group.name });
});

app.post('/api/groups/:groupId/add', authMiddleware, (req, res) => {
  const group = db.groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the creator can add members' });
  const added = [];
  for (const m of req.body.members || []) {
    if (group.members.includes(m)) continue;
    if (!areFriends(req.user.username, m)) return res.status(400).json({ error: m + ' is not your friend' });
    group.members.push(m);
    added.push(m);
  }
  save.groups();
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'members_added', added, members: group.members });
  });
  res.json({ ok: true, added, members: group.members });
});

app.post('/api/groups/:groupId/kick', authMiddleware, (req, res) => {
  const group = db.groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the creator can kick' });
  const { username } = req.body;
  if (username === req.user.username) return res.status(400).json({ error: "Can't kick yourself" });
  group.members = group.members.filter(m => m !== username);
  save.groups();
  const kickedSock = userSockets[username];
  if (kickedSock) io.to(kickedSock).emit('group_kicked', { groupId: group.id, name: group.name });
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'member_kicked', kicked: username, members: group.members });
  });
  res.json({ ok: true, members: group.members });
});

// ── Files ─────────────────────────────────────────────────────────────────────
const MAX_FILE_SIZE = 10 * 1024 * 1024;

app.post('/api/files/upload', authMiddleware, (req, res) => {
  const { name, data, mimeType, roomId, groupId } = req.body;
  if (!name || !data) return res.status(400).json({ error: 'No file data' });
  const buf = Buffer.from(data, 'base64');
  if (buf.length > MAX_FILE_SIZE) return res.status(400).json({ error: 'File too large (max 10MB)' });
  const targetRoom = groupId || roomId;
  if (!targetRoom) return res.status(400).json({ error: 'Provide roomId or groupId' });
  const fileId = uuidv4();
  db.files[fileId] = { id: fileId, name, size: buf.length, mimeType: mimeType || 'application/octet-stream', from: req.user.username, roomId: targetRoom, data, timestamp: Date.now() };
  save.files();
  const msgId = uuidv4();
  const ts = Date.now();
  const msg = { id: msgId, from: req.user.username, text: '', fileId, fileName: name, fileSize: buf.length, fileMime: mimeType, timestamp: ts };
  if (groupId) {
    msg.groupId = groupId;
    const group = db.groups[groupId];
    if (!group || !group.members.includes(req.user.username)) return res.status(403).json({ error: 'Not a member' });
    if (!db.messages[groupId]) db.messages[groupId] = [];
    db.messages[groupId].push(msg);
    group.members.filter(m => m !== req.user.username).forEach(m => {
      const s = userSockets[m];
      if (s) io.to(s).emit('new_group_message', msg);
    });
  } else {
    const to = roomId.split('::').find(u => u !== req.user.username);
    msg.to = to;
    if (!db.messages[roomId]) db.messages[roomId] = [];
    db.messages[roomId].push(msg);
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
  }
  save.messages();
  res.json({ ok: true, fileId, msg });
});

app.get('/api/files/:fileId', authMiddleware, (req, res) => {
  const file = db.files[req.params.fileId];
  if (!file) return res.status(404).json({ error: 'File not found' });
  const buf = Buffer.from(file.data, 'base64');
  res.setHeader('Content-Type', file.mimeType);
  res.setHeader('Content-Disposition', 'attachment; filename="' + file.name + '"');
  res.send(buf);
});

// ── Socket ────────────────────────────────────────────────────────────────────
io.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, JWT_SECRET); next(); }
  catch { next(new Error('Auth failed')); }
});

io.on('connection', (socket) => {
  const username = socket.user.username;
  const user = db.users[username?.toLowerCase()];
  if (!user || user.banned || !user.approved) { socket.emit('banned'); socket.disconnect(); return; }
  userSockets[username] = socket.id;

  getFriends(username).forEach(f => {
    const s = userSockets[f];
    if (s) io.to(s).emit('user_status', { username, online: true });
  });

  socket.on('send_message', ({ to, text }) => {
    if (!to || !text) return;
    const roomId = getRoomId(username, to);
    const msg = { id: uuidv4(), from: username, to, text, timestamp: Date.now() };
    if (!db.messages[roomId]) db.messages[roomId] = [];
    db.messages[roomId].push(msg);
    save.messages();
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
    socket.emit('message_sent', msg);
  });

  socket.on('send_group_message', ({ groupId, text }) => {
    if (!groupId || !text) return;
    const group = db.groups[groupId];
    if (!group || !group.members.includes(username)) return;
    const msg = { id: uuidv4(), from: username, groupId, text, timestamp: Date.now() };
    if (!db.messages[groupId]) db.messages[groupId] = [];
    db.messages[groupId].push(msg);
    save.messages();
    group.members.filter(m => m !== username).forEach(m => {
      const s = userSockets[m];
      if (s) io.to(s).emit('new_group_message', msg);
    });
    socket.emit('group_message_sent', msg);
  });

  socket.on('typing', ({ to, typing, groupId }) => {
    if (groupId) {
      (db.groups[groupId]?.members || []).filter(m => m !== username).forEach(m => {
        const s = userSockets[m];
        if (s) io.to(s).emit('typing', { from: username, typing, groupId });
      });
    } else if (to) {
      const s = userSockets[to];
      if (s) io.to(s).emit('typing', { from: username, typing });
    }
  });

  socket.on('disconnect', () => {
    delete userSockets[username];
    getFriends(username).forEach(f => {
      const s = userSockets[f];
      if (s) io.to(s).emit('user_status', { username, online: false });
    });
  });
});

server.listen(PORT, () => console.log('VaultMsg running on port ' + PORT));
