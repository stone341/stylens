require('dotenv').config();

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const Anthropic = require('@anthropic-ai/sdk');

const app = express();

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname)));

// ---------- Anthropic client ----------
const anthropic = new Anthropic({
  apiKey: process.env.ANTHROPIC_API_KEY || '',
});

// ---------- JSON file store ----------
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PHOTOS_FILE = path.join(DATA_DIR, 'photos.json');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function readJSON(filepath) {
  try {
    if (!fs.existsSync(filepath)) return [];
    const raw = fs.readFileSync(filepath, 'utf-8');
    return JSON.parse(raw);
  } catch { return []; }
}

function writeJSON(filepath, data) {
  fs.writeFileSync(filepath, JSON.stringify(data, null, 2), 'utf-8');
}

function readUsers() { return readJSON(USERS_FILE); }
function writeUsers(data) { writeJSON(USERS_FILE, data); }
function readPhotos() { return readJSON(PHOTOS_FILE); }
function writePhotos(data) { writeJSON(PHOTOS_FILE, data); }

// ---------- Session ----------
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  },
}));

// ---------- Auth middleware ----------
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    req.userId = req.session.userId;
    return next();
  }
  return res.status(401).json({ error: '请先登录' });
}

// ---------- Rate limiter for auth routes ----------
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: '请求过于频繁，请15分钟后再试' },
  standardHeaders: true,
  legacyHeaders: false,
});

// ---------- Style definitions ----------
const STYLE_CATEGORIES = [
  { id: 'quiet-luxury',     name: '静奢风',   en: 'Quiet Luxury' },
  { id: 'streetwear',       name: '街头潮流', en: 'Streetwear' },
  { id: 'minimalist',       name: '极简主义', en: 'Minimalist' },
  { id: 'y2k',              name: 'Y2K复古',  en: 'Y2K Revival' },
  { id: 'preppy',           name: '学院风',   en: 'Preppy Style' },
  { id: 'gorpcore',         name: '工装户外', en: 'Gorpcore' },
  { id: 'new-chinese',      name: '新中式',   en: 'New Chinese' },
  { id: 'dopamine',         name: '多巴胺穿搭', en: 'Dopamine Dressing' },
  { id: 'office-siren',     name: '办公室海妖风', en: 'Office Siren' },
  { id: 'old-money',        name: '老钱风',   en: 'Old Money' },
  { id: 'retro-modern',     name: '复古摩登', en: 'Retro Modern' },
];

function buildStyleList() {
  return STYLE_CATEGORIES.map((s, i) => `${i + 1}. ${s.name} (${s.en})`).join('\n');
}

function buildSystemPrompt() {
  return `你是一位专业的时尚穿搭分析师。你的任务是根据用户上传的穿搭照片，判断其属于哪种流行的穿搭风格。

## 可选的风格类别：
${buildStyleList()}

## 分析要点：
1. 观察服装的廓形（silhouette）、颜色搭配、面料质感、配饰选择
2. 注意整体氛围和风格元素（如：街头感、高级感、复古元素、运动元素等）
3. 结合当下流行趋势进行判断

## 输出格式要求：
你必须严格输出以下 JSON 格式，不要包含任何其他文字：

\`\`\`json
{
  "analysis": "用一句话概括这身穿搭的特点（中文，20字以内）",
  "results": [
    { "id": "风格id", "name": "风格名", "en": "English Name", "confidence": 95 },
    { "id": "风格id", "name": "风格名", "en": "English Name", "confidence": 72 },
    { "id": "风格id", "name": "风格名", "en": "English Name", "confidence": 58 },
    { "id": "风格id", "name": "风格名", "en": "English Name", "confidence": 45 },
    { "id": "风格id", "name": "风格名", "en": "English Name", "confidence": 32 }
  ]
}
\`\`\`

注意：
- results 必须包含全部 11 个风格类别，按 confidence 从高到低排序
- confidence 为 0-100 的整数，top 1 应在 75-98 之间，各项之间差值合理
- 只输出 JSON，不要有任何前言、后缀或解释`;
}

// ========== Auth Routes ==========

// POST /api/auth/register
app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ error: '请填写所有字段' });
    }
    if (username.length < 2 || username.length > 30) {
      return res.status(400).json({ error: '用户名需要2-30个字符' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: '密码至少6个字符' });
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ error: '邮箱格式不正确' });
    }

    const users = readUsers();
    const existing = users.find(u => u.username === username || u.email === email);
    if (existing) {
      return res.status(409).json({ error: '用户名或邮箱已被注册' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const newUser = {
      id: crypto.randomUUID(),
      username,
      email,
      password_hash: passwordHash,
      created_at: new Date().toISOString(),
    };
    users.push(newUser);
    writeUsers(users);

    req.session.userId = newUser.id;
    req.session.username = newUser.username;

    res.status(201).json({ id: newUser.id, username, email });
  } catch (err) {
    console.error('[register]', err.message);
    res.status(500).json({ error: '注册失败' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: '请填写用户名和密码' });
    }

    const users = readUsers();
    const user = users.find(u => u.username === username);
    if (!user) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }

    req.session.regenerate((err) => {
      if (err) console.error('[login] session regenerate failed:', err.message);
      req.session.userId = user.id;
      req.session.username = user.username;
      res.json({ id: user.id, username: user.username, email: user.email });
    });
  } catch (err) {
    console.error('[login]', err.message);
    res.status(500).json({ error: '登录失败' });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error('[logout]', err.message);
      return res.status(500).json({ error: '登出失败' });
    }
    res.clearCookie('connect.sid');
    res.json({ ok: true });
  });
});

// GET /api/auth/me
app.get('/api/auth/me', (req, res) => {
  if (req.session && req.session.userId) {
    return res.json({
      authenticated: true,
      id: req.session.userId,
      username: req.session.username,
    });
  }
  return res.json({ authenticated: false });
});

// ========== Photo API Routes ==========

// GET /api/photos — user's photos grouped by style
app.get('/api/photos', requireAuth, (req, res) => {
  const photos = readPhotos().filter(p => p.user_id === req.userId);
  photos.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

  const collections = {};
  for (const cat of STYLE_CATEGORIES) {
    collections[cat.id] = [];
  }
  for (const photo of photos) {
    if (collections[photo.style_category]) {
      collections[photo.style_category].push({
        id: photo.id,
        dataUrl: photo.data_url,
        style: photo.style_category,
        date: photo.created_at,
      });
    }
  }
  res.json({ collections });
});

// POST /api/photos — save a photo
app.post('/api/photos', requireAuth, (req, res) => {
  const { dataUrl, styleCategory } = req.body;
  if (!dataUrl || !styleCategory) {
    return res.status(400).json({ error: '缺少图片数据或风格类别' });
  }

  const photos = readPhotos();
  const newPhoto = {
    id: crypto.randomUUID(),
    user_id: req.userId,
    style_category: styleCategory,
    data_url: dataUrl,
    created_at: new Date().toISOString(),
  };
  photos.push(newPhoto);
  writePhotos(photos);

  res.status(201).json({ id: newPhoto.id });
});

// DELETE /api/photos/:id
app.delete('/api/photos/:id', requireAuth, (req, res) => {
  const photos = readPhotos();
  const idx = photos.findIndex(p => p.id === req.params.id && p.user_id === req.userId);
  if (idx === -1) {
    return res.status(404).json({ error: '照片不存在' });
  }
  photos.splice(idx, 1);
  writePhotos(photos);
  res.json({ ok: true });
});

// ========== AI Analysis (unchanged, no auth required) ==========

app.post('/api/analyze', async (req, res) => {
  try {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey || apiKey === 'your-api-key-here') {
      return res.status(401).json({
        error: '请先在 .env 文件中设置 ANTHROPIC_API_KEY',
      });
    }

    const { imageDataUrl } = req.body;
    if (!imageDataUrl) {
      return res.status(400).json({ error: '未收到图片数据' });
    }

    const match = imageDataUrl.match(/^data:([^;]+);base64,(.+)$/);
    if (!match) {
      return res.status(400).json({ error: '图片格式无效' });
    }

    const mediaType = match[1];
    const base64Data = match[2];

    console.log(`[analyze] Received image: ${mediaType}, size: ${(base64Data.length / 1024).toFixed(1)} KB`);

    const response = await anthropic.messages.create({
      model: 'claude-sonnet-4-6',
      max_tokens: 2048,
      system: buildSystemPrompt(),
      messages: [{
        role: 'user',
        content: [
          {
            type: 'image',
            source: {
              type: 'base64',
              media_type: mediaType,
              data: base64Data,
            },
          },
          {
            type: 'text',
            text: '请分析这张穿搭照片的风格。',
          },
        ],
      }],
    });

    const textBlocks = response.content.filter(c => c.type === 'text');
    const rawText = textBlocks.map(c => c.text).join('').trim();

    console.log('[analyze] Raw response:', rawText.slice(0, 200));

    let jsonStr = rawText;
    const jsonMatch = rawText.match(/```(?:json)?\s*([\s\S]*?)```/);
    if (jsonMatch) {
      jsonStr = jsonMatch[1].trim();
    }

    const result = JSON.parse(jsonStr);

    if (!result.results || !Array.isArray(result.results)) {
      throw new Error('AI 返回的数据格式不正确');
    }

    const enrichedResults = result.results.map(r => {
      const cat = STYLE_CATEGORIES.find(c => c.id === r.id) || STYLE_CATEGORIES.find(c => c.name === r.name);
      if (cat) {
        return { id: cat.id, name: cat.name, en: cat.en, confidence: r.confidence };
      }
      return r;
    });

    const includedIds = new Set(enrichedResults.map(r => r.id));
    STYLE_CATEGORIES.forEach(cat => {
      if (!includedIds.has(cat.id)) {
        enrichedResults.push({ id: cat.id, name: cat.name, en: cat.en, confidence: 10 });
      }
    });

    res.json({
      analysis: result.analysis || '',
      results: enrichedResults.slice(0, 11),
    });
  } catch (err) {
    console.error('[analyze] Error:', err.message);
    if (err.status === 401 || err.status === 403) {
      return res.status(401).json({ error: 'API Key 无效或未授权，请检查 .env 文件中的 ANTHROPIC_API_KEY' });
    }
    if (err.status === 429) {
      return res.status(429).json({ error: '请求过于频繁，请稍后再试' });
    }
    res.status(500).json({ error: '分析失败: ' + (err.message || '未知错误') });
  }
});

// ---------- Health check ----------
app.get('/api/health', (req, res) => {
  const hasKey = process.env.ANTHROPIC_API_KEY && process.env.ANTHROPIC_API_KEY !== 'your-api-key-here';
  res.json({ ok: true, hasApiKey: hasKey });
});

// ---------- Start ----------
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`StyleLens server running at http://localhost:${PORT}`);
  const hasKey = process.env.ANTHROPIC_API_KEY && process.env.ANTHROPIC_API_KEY !== 'your-api-key-here';
  if (!hasKey) {
    console.warn('⚠  ANTHROPIC_API_KEY 未设置，请在 .env 文件中配置你的 API Key');
  }
});
