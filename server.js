import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import helmet from 'helmet';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import Database from 'better-sqlite3';
import dotenv from 'dotenv';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import multer from 'multer';
import sanitizeHtml from 'sanitize-html';
import { fileTypeFromFile } from 'file-type';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ===== ПУТИ К ДАННЫМ =====
const DATA_DIR = path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const LOGS_DIR = path.join(DATA_DIR, 'logs');
if (!fs.existsSync(LOGS_DIR)) fs.mkdirSync(LOGS_DIR, { recursive: true });

const NEWS_DATA_PATH = path.join(DATA_DIR, 'news-data.json');
const NEWS_DIR = path.join(__dirname, 'news');
const SITEMAP_PATH = path.join(__dirname, 'public', 'sitemap.xml');
const DB_PATH = path.join(DATA_DIR, 'production_lk.db');

dotenv.config();
const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3001;
const isProd = process.env.NODE_ENV === 'production';

// ===== ФУНКЦИИ-ПОМОЩНИКИ =====
function slugify(text) {
  const ru = {
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ё': 'yo', 'ж': 'zh', 'з': 'z', 'и': 'i',
    'й': 'y', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n', 'о': 'o', 'п': 'p', 'р': 'r', 'с': 's', 'т': 't',
    'у': 'u', 'ф': 'f', 'х': 'kh', 'ц': 'ts', 'ч': 'ch', 'ш': 'sh', 'щ': 'shch', 'ъ': '', 'ы': 'y', 'ь': '',
    'э': 'e', 'ю': 'yu', 'я': 'ya', ' ': '-', '_': '-'
  };
  return text.toLowerCase().split('').map(char => ru[char] || (/[a-z0-9-]/.test(char) ? char : '')).join('').replace(/-+/g, '-').replace(/^-|-$/g, '');
}

const SANITIZE_OPTIONS = {
  allowedTags: ['p', 'br', 'strong', 'b', 'em', 'i', 'u', 's', 'h1', 'h2', 'h3', 'ul', 'ol', 'li', 'blockquote', 'a', 'img', 'span', 'div'],
  allowedAttributes: { 'a': ['href', 'target', 'rel'], 'img': ['src', 'alt', 'title'], '*': ['class'] }
};

function sanitizeArticleContent(html) {
  return sanitizeHtml(html || '', SANITIZE_OPTIONS);
}

function sanitizeText(text) {
  return sanitizeHtml(String(text || ''), { allowedTags: [], allowedAttributes: {} });
}

function sanitizeImagePath(p) {
  if (!p) return '/img/news-dopog-2026.jpg';
  const str = String(p).trim();
  if (/^\/img\/[\w\-./]+\.(jpe?g|png|webp|gif)$/i.test(str)) return str;
  if (/^https?:\/\/[\w\-./]+\.(jpe?g|png|webp|gif)$/i.test(str)) return str;
  return '/img/news-dopog-2026.jpg';
}

function escapeAttr(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#039;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function logSecurityEvent(event, data = {}) {
  try {
    const now = new Date();
    const day = now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0') + '-' + String(now.getDate()).padStart(2, '0');
    const logPath = path.join(LOGS_DIR, `security-${day}.log`);
    fs.appendFileSync(logPath, JSON.stringify({ ts: now.toISOString(), event, ...data }) + '\n', 'utf-8');
  } catch (err) { console.error(err); }
}

// ===== БАЗА ДАННЫХ =====
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    company TEXT,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS vacancies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

const adminExists = db.prepare('SELECT id FROM users WHERE role = ?').get('admin');
if (!adminExists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_INITIAL_PASSWORD || 'admin123', 12);
  db.prepare('INSERT INTO users (username, password_hash, company, role) VALUES (?, ?, ?, ?)').run('admin', hash, 'Администратор CMS', 'admin');
  console.log('✅ Администратор создан. Логин: admin, Пароль: ' + (process.env.ADMIN_INITIAL_PASSWORD || 'admin123'));
}

// ===== MIDDLEWARE =====
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: true, limit: '50kb' }));
app.use(cookieParser());

app.use(cors({
  origin: isProd
    ? ['https://admin.lkmotor.ru', 'https://lkmotor.ru']
    : ['http://localhost:3000', 'http://localhost:3001', 'http://localhost:5173'],
  credentials: true
}));

// Rate Limiters
const rlKey = (req) => ipKeyGenerator(req.ip);
const rlBase = { standardHeaders: 'draft-7', legacyHeaders: false, keyGenerator: rlKey, validate: { trustProxy: false } };
const authLimiter = rateLimit({ ...rlBase, windowMs: 15 * 60 * 1000, limit: 10, skipSuccessfulRequests: true });
const writeLimiter = rateLimit({ ...rlBase, windowMs: 15 * 60 * 1000, limit: 30, skipFailedRequests: true });
const readLimiter = rateLimit({ ...rlBase, windowMs: 60 * 1000, limit: 60 });

// ===== РАЗДАЧА СТАТИКИ =====
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'deny' }));
app.use('/admin', express.static(path.join(__dirname, 'admin'), { dotfiles: 'deny' }));
app.use('/src', express.static(path.join(__dirname, 'src'), { dotfiles: 'deny' }));
app.use('/news', express.static(path.join(__dirname, 'news'), { dotfiles: 'deny' }));

// ===== АВТОРИЗАЦИЯ =====
function authMiddleware(req, res, next) {
  const token = req.cookies.auth_token;
  if (!token) return res.status(401).json({ error: 'Не авторизован' });

  const session = db.prepare(`
    SELECT s.token, u.* FROM sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token = ? AND datetime(s.expires_at) > datetime('now')
  `).get(token);

  if (!session) {
    res.clearCookie('auth_token');
    return res.status(401).json({ error: 'Сессия истекла' });
  }
  req.user = session;
  next();
}

// ===== ЗАГРУЗКА КАРТИНОК =====
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(__dirname, 'public', 'img');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || '.jpg';
    cb(null, `news-${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = /jpeg|jpg|png|webp/;
    if (allowed.test(file.mimetype) && allowed.test(path.extname(file.originalname).toLowerCase())) {
      return cb(null, true);
    }
    cb(new Error('Разрешены только JPG, PNG, WEBP'));
  }
});

async function validateImageMagicBytes(req, res, next) {
  if (!req.file) return next();
  try {
    const detected = await fileTypeFromFile(req.file.path);
    const ALLOWED_MIMES = ['image/jpeg', 'image/png', 'image/webp'];
    if (!detected || !ALLOWED_MIMES.includes(detected.mime)) {
      fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Формат файла не разрешен' });
    }
    const realExt = detected.ext === 'jpeg' ? 'jpg' : detected.ext;
    const currentExt = path.extname(req.file.filename).replace('.', '').toLowerCase();
    if (realExt !== currentExt) {
      const newFilename = req.file.filename.replace(/\.[^.]+$/, `.${realExt}`);
      fs.renameSync(req.file.path, path.join(path.dirname(req.file.path), newFilename));
      req.file.filename = newFilename;
    }
    next();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка проверки файла' });
  }
}

// ===== API АВТОРИЗАЦИИ =====
app.post('/api/login', authLimiter, (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?)').get((username || '').trim());

  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    logSecurityEvent('login_failed', { username, ip: req.ip });
    return res.status(401).json({ error: 'Неверный логин или пароль' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(token, user.id, expiresAt);

  res.cookie('auth_token', token, { httpOnly: true, secure: isProd, sameSite: 'strict', maxAge: 7 * 24 * 60 * 60 * 1000 });
  res.json({ success: true, user: { username: user.username, role: user.role } });
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role });
});

app.post('/api/logout', writeLimiter, (req, res) => {
  const token = req.cookies.auth_token;
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.clearCookie('auth_token');
  res.json({ success: true });
});

// ===== API НОВОСТЕЙ =====
app.get('/api/news', readLimiter, (req, res) => {
  if (!fs.existsSync(NEWS_DATA_PATH)) return res.json([]);
  try {
    const news = JSON.parse(fs.readFileSync(NEWS_DATA_PATH, 'utf-8'));
    res.json(news);
  } catch (e) {
    res.json([]);
  }
});

// --- СОЗДАНИЕ НОВОСТИ ---
app.post('/api/admin/news', writeLimiter, authMiddleware, upload.single('imageFile'), validateImageMagicBytes, (req, res) => {
  const { title, category, excerpt, content, selectedImage, imageAlt } = req.body;
  if (!title || !content) return res.status(400).json({ error: 'Заполните заголовок и содержание' });

  const cleanTitle = sanitizeText(title).trim();
  const cleanContent = sanitizeArticleContent(content);
  if (!cleanTitle || !cleanContent) return res.status(400).json({ error: 'Пустые поля после очистки' });

  let imagePath = sanitizeImagePath(selectedImage);
  if (req.file) imagePath = `/img/${req.file.filename}`;

  const slug = slugify(cleanTitle) || `news-${Date.now()}`;
  const fileName = `${slug}.html`;
  const pageUrl = `/news/${fileName}`;
  const now = new Date().toISOString().split('T')[0];

  const article = {
    id: Date.now(),
    slug,
    title: cleanTitle,
    category: sanitizeText(category || 'Законодательство').trim(),
    excerpt: excerpt ? sanitizeText(excerpt).trim() : '',
    content: cleanContent,
    image: imagePath,
    imageAlt: sanitizeText(imageAlt || title).trim(),
    date: now,
    url: pageUrl
  };

  let allNews = [];
  if (fs.existsSync(NEWS_DATA_PATH)) {
    try { allNews = JSON.parse(fs.readFileSync(NEWS_DATA_PATH, 'utf-8')); } catch (e) { }
  }
  allNews.unshift(article);
  fs.writeFileSync(NEWS_DATA_PATH, JSON.stringify(allNews, null, 2), 'utf-8');

  if (!fs.existsSync(NEWS_DIR)) fs.mkdirSync(NEWS_DIR, { recursive: true });

  const articleHtml = `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeAttr(article.title)} — ООО «ЛК-Мотор»</title>
  <meta name="description" content="${escapeAttr(article.excerpt)}">
  <link rel="canonical" href="https://lkmotor.ru${pageUrl}">
  
  <link rel="stylesheet" href="/src/fonts.css">
  <link rel="stylesheet" href="/src/theme.css">
  <link rel="stylesheet" href="/src/header.css">
  <link rel="stylesheet" href="/src/style.css">
  <link rel="stylesheet" href="/src/footer.css">
</head>
<body style="background:#ffffff;">
  <header style="background: rgba(5, 60, 60, 0.95);">
    <div class="container header-flex">
      <div class="header-left">
        <a href="/" class="logo-link"><img class="logo" src="/img/logo2.png" alt="ЛК-Мотор"></a>
      </div>
      <div class="header-right">
        <a href="/news.html" style="color:#ffffff; text-decoration:none; font-weight:700; font-size:14px;">
          <i class="fas fa-arrow-left"></i> Все новости
        </a>
      </div>
    </div>
  </header>
  <main style="padding-top: 100px; padding-bottom: 70px;">
    <article class="wrap" style="max-width: 820px;">
      <nav style="font-size: 13px; color: #64748b; margin-bottom: 20px;">
        <a href="/" style="color: #053c3c; text-decoration: none;">Главная</a> / 
        <a href="/news.html" style="color: #053c3c; text-decoration: none;">Все новости</a> / 
        <span>${escapeAttr(article.category)}</span>
      </nav>
      <span class="news-subtitle-tag" style="margin-bottom: 14px;">${escapeAttr(article.category)}</span>
      <h1 style="font-size: clamp(26px, 3.4vw, 40px); font-weight: 800; color: #0f172a; margin-bottom: 16px;">${escapeAttr(article.title)}</h1>
      <div style="font-size: 13px; color: #64748b; margin-bottom: 25px;"><i class="far fa-calendar-alt"></i> ${now}</div>
      <img src="${escapeAttr(article.image)}" alt="${escapeAttr(article.imageAlt)}" style="width: 100%; border-radius: 14px; margin-bottom: 30px; max-height: 420px; object-fit: cover;">
      <div class="article-content" style="font-size: 16px; line-height: 1.8; color: #334155;">
        ${article.content.replace(/\n/g, '<br><br>')}
      </div>
    </article>
  </main>
</body>
</html>`;

  fs.writeFileSync(path.join(NEWS_DIR, fileName), articleHtml, 'utf-8');
  res.json({ success: true, url: pageUrl });
});

// --- РЕДАКТИРОВАНИЕ НОВОСТИ ---
app.put('/api/admin/news/:id', writeLimiter, authMiddleware, upload.single('imageFile'), validateImageMagicBytes, (req, res) => {
  const { id } = req.params;
  const { title, category, excerpt, content, selectedImage, imageAlt } = req.body;

  if (!fs.existsSync(NEWS_DATA_PATH)) return res.status(404).json({ error: 'Новости не найдены' });
  let allNews = JSON.parse(fs.readFileSync(NEWS_DATA_PATH, 'utf-8'));
  const idx = allNews.findIndex(n => String(n.id) === String(id));
  if (idx === -1) return res.status(404).json({ error: 'Новость не найдена' });

  const existing = allNews[idx];
  existing.title = title ? sanitizeText(title).trim() : existing.title;
  existing.category = category ? sanitizeText(category).trim() : existing.category;
  existing.excerpt = excerpt ? sanitizeText(excerpt).trim() : existing.excerpt;
  existing.content = content ? sanitizeArticleContent(content) : existing.content;
  existing.imageAlt = imageAlt ? sanitizeText(imageAlt).trim() : existing.imageAlt;

  if (req.file) {
    existing.image = `/img/${req.file.filename}`;
  } else if (selectedImage) {
    existing.image = sanitizeImagePath(selectedImage);
  }

  allNews[idx] = existing;
  fs.writeFileSync(NEWS_DATA_PATH, JSON.stringify(allNews, null, 2), 'utf-8');

  const fileName = `${existing.slug}.html`;
  const pageUrl = `/news/${fileName}`;
  const now = existing.date || new Date().toISOString().split('T')[0];

  const articleHtml = `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeAttr(existing.title)} — ООО «ЛК-Мотор»</title>
  <meta name="description" content="${escapeAttr(existing.excerpt)}">
  <link rel="canonical" href="https://lkmotor.ru${pageUrl}">
  
  <link rel="stylesheet" href="/src/fonts.css">
  <link rel="stylesheet" href="/src/theme.css">
  <link rel="stylesheet" href="/src/header.css">
  <link rel="stylesheet" href="/src/style.css">
  <link rel="stylesheet" href="/src/footer.css">
</head>
<body style="background:#ffffff;">
  <header style="background: rgba(5, 60, 60, 0.95);">
    <div class="container header-flex">
      <div class="header-left">
        <a href="/" class="logo-link"><img class="logo" src="/img/logo2.png" alt="ЛК-Мотор"></a>
      </div>
      <div class="header-right">
        <a href="/news.html" style="color:#ffffff; text-decoration:none; font-weight:700; font-size:14px;">
          <i class="fas fa-arrow-left"></i> Все новости
        </a>
      </div>
    </div>
  </header>
  <main style="padding-top: 100px; padding-bottom: 70px;">
    <article class="wrap" style="max-width: 820px;">
      <nav style="font-size: 13px; color: #64748b; margin-bottom: 20px;">
        <a href="/" style="color: #053c3c; text-decoration: none;">Главная</a> / 
        <a href="/news.html" style="color: #053c3c; text-decoration: none;">Все новости</a> / 
        <span>${escapeAttr(existing.category)}</span>
      </nav>
      <span class="news-subtitle-tag" style="margin-bottom: 14px;">${escapeAttr(existing.category)}</span>
      <h1 style="font-size: clamp(26px, 3.4vw, 40px); font-weight: 800; color: #0f172a; margin-bottom: 16px;">${escapeAttr(existing.title)}</h1>
      <div style="font-size: 13px; color: #64748b; margin-bottom: 25px;"><i class="far fa-calendar-alt"></i> ${now}</div>
      <img src="${escapeAttr(existing.image)}" alt="${escapeAttr(existing.imageAlt)}" style="width: 100%; border-radius: 14px; margin-bottom: 30px; max-height: 420px; object-fit: cover;">
      <div class="article-content" style="font-size: 16px; line-height: 1.8; color: #334155;">
        ${existing.content.replace(/\n/g, '<br><br>')}
      </div>
    </article>
  </main>
</body>
</html>`;

  fs.writeFileSync(path.join(NEWS_DIR, fileName), articleHtml, 'utf-8');
  res.json({ success: true });
});

app.delete('/api/admin/news/:id', writeLimiter, authMiddleware, (req, res) => {
  const { id } = req.params;
  if (!fs.existsSync(NEWS_DATA_PATH)) return res.status(404).json({ error: 'Новости не найдены' });

  let allNews = JSON.parse(fs.readFileSync(NEWS_DATA_PATH, 'utf-8'));
  const article = allNews.find(n => String(n.id) === String(id));
  if (!article) return res.status(404).json({ error: 'Новость не найдена' });

  allNews = allNews.filter(n => String(n.id) !== String(id));
  fs.writeFileSync(NEWS_DATA_PATH, JSON.stringify(allNews, null, 2), 'utf-8');

  const filePath = path.join(NEWS_DIR, `${article.slug}.html`);
  if (fs.existsSync(filePath)) fs.unlinkSync(filePath);

  res.json({ success: true });
});

// ===== API ВАКАНСИЙ =====
app.get('/api/vacancies', readLimiter, (req, res) => {
  try {
    const vacancies = db.prepare('SELECT id, title, details, description FROM vacancies ORDER BY id DESC').all();
    res.json(vacancies);
  } catch (err) {
    console.error('Ошибка чтения вакансий:', err);
    res.json([]);
  }
});

app.get('/api/admin/vacancies', readLimiter, authMiddleware, (req, res) => {
  const vacancies = db.prepare('SELECT id, title, details, description FROM vacancies ORDER BY id DESC').all();
  res.json(vacancies);
});

app.post('/api/admin/vacancies', writeLimiter, authMiddleware, (req, res) => {
  const cleanTitle = sanitizeText(req.body.title).trim();
  const cleanDetails = sanitizeText(req.body.details).trim();
  const rawDesc = req.body.description ?? req.body.desc;
  const cleanDesc = sanitizeText(rawDesc).trim();

  if (!cleanTitle || !cleanDesc) return res.status(400).json({ error: 'Заполните поля' });

  const result = db.prepare('INSERT INTO vacancies (title, details, description) VALUES (?, ?, ?)').run(cleanTitle, cleanDetails, cleanDesc);
  res.json({ success: true, id: result.lastInsertRowid });
});

app.put('/api/admin/vacancies/:id', writeLimiter, authMiddleware, (req, res) => {
  const cleanTitle = sanitizeText(req.body.title).trim();
  const cleanDetails = sanitizeText(req.body.details).trim();
  const rawDesc = req.body.description ?? req.body.desc;
  const cleanDesc = sanitizeText(rawDesc).trim();

  if (!cleanTitle || !cleanDesc) return res.status(400).json({ error: 'Заполните поля' });

  db.prepare('UPDATE vacancies SET title = ?, details = ?, description = ? WHERE id = ?').run(cleanTitle, cleanDetails, cleanDesc, req.params.id);
  res.json({ success: true });
});

app.delete('/api/admin/vacancies/:id', writeLimiter, authMiddleware, (req, res) => {
  db.prepare('DELETE FROM vacancies WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// ===== СТРАНИЦЫ =====
app.get('/', (req, res) => {
  res.redirect('/admin/login.html');
});

// ===== ЗАПУСК =====
app.listen(PORT, () => {
  console.log(`🛠️ Сервер CMS (lk.lkmotor.ru) запущен на http://localhost:${PORT}`);
});