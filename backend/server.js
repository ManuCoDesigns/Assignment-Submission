require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const db = require('./db');
const { authenticateToken } = require('./auth_middleware');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'supersecret';

// Ensure uploads folder exists
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(uploadDir));
app.use('/frontend', express.static(path.join(__dirname, '..', 'frontend')));

// Multer config
const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) => {
    const safe = Date.now() + '-' + file.originalname.replace(/\s+/g, '_');
    cb(null, safe);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 20 * 1024 * 1024 }, // 20 MB
  fileFilter: (_, file, cb) => {
    if (!['application/pdf', 'video/mp4'].includes(file.mimetype)) {
      return cb(new Error('Unsupported file type'));
    }
    cb(null, true);
  }
});

// ROUTES

// Root redirect
app.get('/', (req, res) => res.redirect('/frontend/login.html'));

// REGISTER
app.post('/api/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password)
    return res.status(400).json({ error: 'Missing fields' });

  try {
    const exists = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (exists) return res.status(400).json({ error: 'Email already registered' });

    // Securely hash password
    const hash = await bcrypt.hash(password, 10);
    db.prepare('INSERT INTO users (username, email, password_hash) VALUES (?,?,?)')
      .run(username, email, hash);

    console.log(`User registered: ${email}`);
    res.json({ message: 'Registered successfully' });
  } catch (err) {
    console.error('Registration error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// LOGIN
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Missing credentials' });

  try {
    const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    // Compare password hash
    const ok = await bcrypt.compare(password, user.password_hash);

    // Debugging logs
    console.log('Login attempt:', email);
    console.log('Stored hash:', user.password_hash);
    console.log('Password match:', ok);

    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign(
      { id: user.id, username: user.username, email: user.email },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    console.log(`Login success: ${email}`);
    res.json({ token, user: { id: user.id, username: user.username } });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

// FILE UPLOAD
app.post('/api/upload', authenticateToken, upload.single('file'), (req, res) => {
  const file = req.file;
  const privacy = req.body.privacy === 'public' ? 'public' : 'private';
  if (!file) return res.status(400).json({ error: 'No file uploaded' });

  db.prepare(`
    INSERT INTO files (filename, original_name, path, size_bytes, privacy, uploaded_by)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    file.filename,
    file.originalname,
    `/uploads/${file.filename}`,
    file.size,
    privacy,
    req.user.id
  );

  console.log(`Uploaded: ${file.originalname} by ${req.user.username} (${privacy})`);
  res.json({ message: 'File uploaded successfully' });
});

// PUBLIC FILES
app.get('/api/public-files', (req, res) => {
  const files = db
    .prepare('SELECT * FROM files WHERE privacy = ? ORDER BY uploaded_at DESC')
    .all('public');
  res.json({ files });
});

// MY FILES
app.get('/api/my-files', authenticateToken, (req, res) => {
  const files = db
    .prepare('SELECT * FROM files WHERE uploaded_by = ? ORDER BY uploaded_at DESC')
    .all(req.user.id);
  res.json({ files });
});

// DOWNLOAD
app.get('/api/files/:id/download', (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id=?').get(req.params.id);
  if (!file) return res.status(404).json({ error: 'File not found' });

  if (file.privacy === 'private') {
    const token = req.headers.authorization?.split(' ')[1] || req.query.token;
    if (!token) return res.status(403).json({ error: 'Private file - token required' });
    try {
      jwt.verify(token, JWT_SECRET);
    } catch {
      return res.status(403).json({ error: 'Invalid token' });
    }
  }

  const filepath = path.join(__dirname, file.path.replace('/uploads/', 'uploads/'));
  if (!fs.existsSync(filepath)) return res.status(404).json({ error: 'File missing' });

  console.log(`Download: ${file.original_name}`);
  res.download(filepath, file.original_name);
});

// DELETE FILE
app.delete('/api/files/:id', authenticateToken, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id=?').get(req.params.id);
  if (!file) return res.status(404).json({ error: 'Not found' });
  if (file.uploaded_by !== req.user.id)
    return res.status(403).json({ error: 'Unauthorized' });

  const filepath = path.join(__dirname, file.path.replace('/uploads/', 'uploads/'));
  if (fs.existsSync(filepath)) fs.unlinkSync(filepath);
  db.prepare('DELETE FROM files WHERE id=?').run(req.params.id);

  console.log(`Deleted file ${file.original_name} by ${req.user.username}`);
  res.json({ message: 'File deleted successfully' });
});

// START SERVER
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
