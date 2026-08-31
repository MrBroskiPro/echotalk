const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const session = require('express-session');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const db = require('./database');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

// Session middleware
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || uuidv4(),
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 7 * 24 * 60 * 60 * 1000 } // 7 days
});

app.use(sessionMiddleware);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// Share session with socket.io
io.engine.use(sessionMiddleware);

// Middleware to check authentication
function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!user || user.is_banned) {
    req.session.destroy();
    return res.status(403).json({ error: 'Account banned or not found' });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || !req.user.is_admin) {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

// ============ AUTH ROUTES ============

app.post('/api/signup', (req, res) => {
  const { email, nickname, password } = req.body;
  
  if (!email || !nickname || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(nickname)) {
    return res.status(400).json({ error: 'Nickname must be 3-20 characters (letters, numbers, underscores)' });
  }
  
  const existingEmail = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existingEmail) {
    return res.status(400).json({ error: 'Email already registered' });
  }
  
  const existingNickname = db.prepare('SELECT id FROM users WHERE nickname = ?').get(nickname);
  if (existingNickname) {
    return res.status(400).json({ error: 'Nickname already taken' });
  }
  
  const hashedPassword = bcrypt.hashSync(password, 10);
  const result = db.prepare(
    'INSERT INTO users (email, nickname, password) VALUES (?, ?, ?)'
  ).run(email, nickname, hashedPassword);
  
  req.session.userId = result.lastInsertRowid;
  res.json({ success: true, user: { id: result.lastInsertRowid, nickname, email } });
});

app.post('/api/login', (req, res) => {
  const { nickname, password } = req.body;
  
  const user = db.prepare('SELECT * FROM users WHERE nickname = ?').get(nickname);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  if (user.is_banned) {
    return res.status(403).json({ error: 'Your account has been banned' });
  }
  
  if (!bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  db.prepare('UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(user.id);
  
  req.session.userId = user.id;
  res.json({ 
    success: true, 
    user: { id: user.id, nickname: user.nickname, email: user.email, is_admin: user.is_admin }
  });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    id: req.user.id,
    nickname: req.user.nickname,
    email: req.user.email,
    is_admin: req.user.is_admin
  });
});

// ============ USER ROUTES ============

app.get('/api/users/search', requireAuth, (req, res) => {
  const { q } = req.query;
  if (!q) return res.json([]);
  
  const users = db.prepare(`
    SELECT id, nickname FROM users 
    WHERE nickname LIKE ? AND id != ? AND is_banned = 0
    LIMIT 20
  `).all(`%${q}%`, req.user.id);
  
  res.json(users);
});

app.get('/api/friends', requireAuth, (req, res) => {
  const friends = db.prepare(`
    SELECT u.id, u.nickname, 
      CASE WHEN f.user_id = ? THEN f.friend_id ELSE f.user_id END as friend_id,
      f.status
    FROM friendships f
    JOIN users u ON u.id = CASE WHEN f.user_id = ? THEN f.friend_id ELSE f.user_id END
    WHERE (f.user_id = ? OR f.friend_id = ?) AND f.status = 'accepted'
  `).all(req.user.id, req.user.id, req.user.id, req.user.id);
  
  res.json(friends);
});

app.get('/api/friends/requests', requireAuth, (req, res) => {
  const requests = db.prepare(`
    SELECT u.id, u.nickname, f.created_at
    FROM friendships f
    JOIN users u ON u.id = f.user_id
    WHERE f.friend_id = ? AND f.status = 'pending'
    ORDER BY f.created_at DESC
  `).all(req.user.id);
  
  res.json(requests);
});

app.post('/api/friends/request', requireAuth, (req, res) => {
  const { friendId } = req.body;
  
  if (friendId == req.user.id) {
    return res.status(400).json({ error: 'Cannot add yourself' });
  }
  
  const friend = db.prepare('SELECT id FROM users WHERE id = ? AND is_banned = 0').get(friendId);
  if (!friend) {
    return res.status(404).json({ error: 'User not found' });
  }
  
  const existing = db.prepare(`
    SELECT id, status FROM friendships 
    WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)
  `).get(req.user.id, friendId, friendId, req.user.id);
  
  if (existing) {
    return res.status(400).json({ error: 'Friendship already exists', status: existing.status });
  }
  
  db.prepare('INSERT INTO friendships (user_id, friend_id) VALUES (?, ?)').run(req.user.id, friendId);
  res.json({ success: true });
});

app.post('/api/friends/accept', requireAuth, (req, res) => {
  const { requestId } = req.body;
  
  const result = db.prepare(`
    UPDATE friendships SET status = 'accepted' 
    WHERE id = ? AND friend_id = ? AND status = 'pending'
  `).run(requestId, req.user.id);
  
  if (result.changes === 0) {
    return res.status(404).json({ error: 'Request not found' });
  }
  
  res.json({ success: true });
});

app.post('/api/friends/reject', requireAuth, (req, res) => {
  const { requestId } = req.body;
  
  db.prepare(`
    DELETE FROM friendships 
    WHERE id = ? AND friend_id = ? AND status = 'pending'
  `).run(requestId, req.user.id);
  
  res.json({ success: true });
});

app.get('/api/messages/:friendId', requireAuth, (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  
  const messages = db.prepare(`
    SELECT m.*, 
      (SELECT nickname FROM users WHERE id = m.sender_id) as sender_nickname
    FROM messages m
    WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
    ORDER BY created_at DESC
    LIMIT ?
  `).all(req.user.id, req.params.friendId, req.params.friendId, req.user.id, limit).reverse();
  
  res.json(messages);
});

// ============ ADMIN ROUTES ============

app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT id, email, nickname, is_admin, is_banned, created_at, last_seen
    FROM users ORDER BY created_at DESC
  `).all();
  res.json(users);
});

app.post('/api/admin/ban/:userId', requireAuth, requireAdmin, (req, res) => {
  const result = db.prepare('UPDATE users SET is_banned = 1 WHERE id = ? AND id != ?')
    .run(req.params.userId, req.user.id);
  
  if (result.changes === 0) {
    return res.status(404).json({ error: 'User not found or cannot ban self' });
  }
  
  // Disconnect user if online
  for (const [socketId, socket] of io.sockets.sockets) {
    if (socket.handshake.session?.userId == req.params.userId) {
      socket.emit('banned');
      socket.disconnect();
    }
  }
  
  res.json({ success: true });
});

app.post('/api/admin/unban/:userId', requireAuth, requireAdmin, (req, res) => {
  db.prepare('UPDATE users SET is_banned = 0 WHERE id = ?').run(req.params.userId);
  res.json({ success: true });
});

app.post('/api/admin/delete/:userId', requireAuth, requireAdmin, (req, res) => {
  const result = db.prepare('DELETE FROM users WHERE id = ? AND id != ?')
    .run(req.params.userId, req.user.id);
  
  if (result.changes === 0) {
    return res.status(404).json({ error: 'User not found or cannot delete self' });
  }
  
  db.prepare('DELETE FROM friendships WHERE user_id = ? OR friend_id = ?')
    .run(req.params.userId, req.params.userId);
  db.prepare('DELETE FROM messages WHERE sender_id = ? OR receiver_id = ?')
    .run(req.params.userId, req.params.userId);
  
  res.json({ success: true });
});

app.post('/api/admin/reset-password/:userId', requireAuth, requireAdmin, (req, res) => {
  const { newPassword } = req.body;
  if (!newPassword || newPassword.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  
  const hashed = bcrypt.hashSync(newPassword, 10);
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashed, req.params.userId);
  res.json({ success: true });
});

// ============ SOCKET.IO (REAL-TIME CHAT) ============

io.on('connection', (socket) => {
  const session = socket.handshake.session;
  if (!session || !session.userId) {
    socket.disconnect();
    return;
  }
  
  const user = db.prepare('SELECT id, nickname, is_banned FROM users WHERE id = ?').get(session.userId);
  if (!user || user.is_banned) {
    socket.disconnect();
    return;
  }
  
  socket.userId = user.id;
  socket.nickname = user.nickname;
  
  // Update last seen
  db.prepare('UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(user.id);
  
  socket.join(`user:${user.id}`);
  
  // Broadcast online status to friends
  const friends = db.prepare(`
    SELECT CASE WHEN user_id = ? THEN friend_id ELSE user_id END as friend_id
    FROM friendships WHERE (user_id = ? OR friend_id = ?) AND status = 'accepted'
  `).all(user.id, user.id, user.id);
  
  friends.forEach(f => {
    io.to(`user:${f.friend_id}`).emit('user:online', { userId: user.id, nickname: user.nickname });
  });
  
  // Handle incoming message
  socket.on('message:send', (data) => {
    const { receiverId, content } = data;
    if (!content || !content.trim()) return;
    
    // Verify friendship
    const isFriend = db.prepare(`
      SELECT id FROM friendships 
      WHERE ((user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)) AND status = 'accepted'
    `).get(user.id, receiverId, receiverId, user.id);
    
    if (!isFriend) return;
    
    const receiver = db.prepare('SELECT id FROM users WHERE id = ? AND is_banned = 0').get(receiverId);
    if (!receiver) return;
    
    const result = db.prepare(
      'INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)'
    ).run(user.id, receiverId, content.trim());
    
    const message = {
      id: result.lastInsertRowid,
      sender_id: user.id,
      sender_nickname: user.nickname,
      receiver_id: receiverId,
      content: content.trim(),
      created_at: new Date().toISOString()
    };
    
    // Send to both users
    io.to(`user:${user.id}`).emit('message:receive', message);
    io.to(`user:${receiverId}`).emit('message:receive', message);
  });
  
  socket.on('typing', ({ receiverId }) => {
    io.to(`user:${receiverId}`).emit('typing', { userId: user.id, nickname: user.nickname });
  });
  
  socket.on('disconnect', () => {
    friends.forEach(f => {
      io.to(`user:${f.friend_id}`).emit('user:offline', { userId: user.id });
    });
  });
});

// ============ START SERVER ============

const PORT = process.env.PORT || 3000;

// Initialize database first, then start server
db.init().then(() => {
  server.listen(PORT, () => {
    console.log(`🚀 Chat server running at http://localhost:${PORT}`);
    console.log(`📝 Default admin: nickname=admin, password=admin123`);
  });
}).catch(err => {
  console.error('❌ Failed to initialize database:', err);
  process.exit(1);
});