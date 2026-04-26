const express = require('express');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');

const app  = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Simple cookie parser (no extra dep)
app.use((req, res, next) => {
  req.cookies = {};
  (req.headers.cookie || '').split(';').forEach(c => {
    const [k, ...v] = c.trim().split('=');
    if (k) req.cookies[k.trim()] = v.join('=').trim();
  });
  next();
});

const DATA     = path.join(__dirname, 'data');
const F_BOOK   = path.join(DATA, 'bookings.json');
const F_CFG    = path.join(DATA, 'config.json');
const F_USERS  = path.join(DATA, 'users.json');
const F_BLOCK  = path.join(DATA, 'blocked-dates.json');

const sessions = new Map(); // sid -> { userId, name, email, role, expiresAt }

// ── HELPERS ──────────────────────────────────────────────────────────────────
const readJSON  = f => { try { return JSON.parse(fs.readFileSync(f,'utf8')); } catch { return null; } };
const writeJSON = (f,d) => fs.writeFileSync(f, JSON.stringify(d,null,2));
const hash      = (pw,salt) => crypto.createHash('sha256').update(pw+salt).digest('hex');
const makeSid   = () => crypto.randomBytes(32).toString('hex');

function getSession(req) {
  const sid = req.cookies.sessionId;
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s || s.expiresAt < Date.now()) { sessions.delete(sid); return null; }
  return s;
}
const requireAuth = (req,res,next) => {
  const s = getSession(req);
  if (!s) return res.status(401).json({ error: 'Not logged in.' });
  req.session = s; next();
};
const requireInstructor = (req,res,next) => {
  const s = getSession(req);
  if (!s || s.role !== 'instructor') return res.status(403).json({ error: 'Access denied.' });
  req.session = s; next();
};

function setCookie(res, sid) {
  res.setHeader('Set-Cookie',
    `sessionId=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800`);
}

// ── INIT ─────────────────────────────────────────────────────────────────────
function init() {
  if (!readJSON(F_USERS))  writeJSON(F_USERS, []);
  if (!readJSON(F_BLOCK))  writeJSON(F_BLOCK, []);
  if (!readJSON(F_BOOK))   writeJSON(F_BOOK, []);

  const users = readJSON(F_USERS) || [];
  if (!users.find(u => u.role === 'instructor')) {
    const salt = crypto.randomBytes(16).toString('hex');
    users.push({
      id: `user_${Date.now()}`,
      name: 'Coach',
      email: 'coach@swimpro.com',
      passwordHash: hash('swim2026', salt),
      salt,
      role: 'instructor',
      createdAt: new Date().toISOString()
    });
    writeJSON(F_USERS, users);
    console.log('\n👤 Instructor account auto-created:');
    console.log('   Email:    coach@swimpro.com');
    console.log('   Password: swim2026');
    console.log('   (Change these in data/users.json after first login)\n');
  }
}

// ── SLOT GENERATION ───────────────────────────────────────────────────────────
function generateSlots() {
  const cfg      = readJSON(F_CFG) || {};
  const bookings = readJSON(F_BOOK) || [];
  const blocked  = new Set(readJSON(F_BLOCK) || []);
  const bookedKeys = new Set(bookings.map(b => `${b.date}|${b.time}|${b.duration}`));
  const slots = [];
  const today = new Date(); today.setHours(0,0,0,0);

  for (let d = 1; d <= (cfg.weeksAhead||4) * 7; d++) {
    const dt = new Date(today); dt.setDate(today.getDate() + d);
    const dow = dt.getDay();
    const dc  = cfg.schedule?.[String(dow)];
    if (!dc?.times?.length) continue;
    const ds = `${dt.getFullYear()}-${String(dt.getMonth()+1).padStart(2,'0')}-${String(dt.getDate()).padStart(2,'0')}`;
    if (blocked.has(ds)) continue;
    for (const time of dc.times) {
      for (const dur of (cfg.durations||[30,60])) {
        const key = `${ds}|${time}|${dur}`;
        slots.push({ id: key, date: ds, time, duration: dur, booked: bookedKeys.has(key), price: dur===30?40:60 });
      }
    }
  }
  return slots;
}

// ── AUTH ──────────────────────────────────────────────────────────────────────
app.get('/api/auth/me', (req, res) => {
  const s = getSession(req);
  res.json({ user: s ? { id:s.userId, name:s.name, email:s.email, role:s.role } : null });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required.' });
  const users = readJSON(F_USERS) || [];
  const user  = users.find(u => u.email.toLowerCase() === email.toLowerCase().trim());
  if (!user || hash(password, user.salt) !== user.passwordHash)
    return res.status(401).json({ error: 'Incorrect email or password.' });
  const sid = makeSid();
  sessions.set(sid, { userId:user.id, name:user.name, email:user.email, role:user.role, expiresAt: Date.now()+604800000 });
  setCookie(res, sid);
  res.json({ success:true, user:{ id:user.id, name:user.name, email:user.email, role:user.role } });
});

app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body;
  if (!name?.trim() || !email?.trim() || !password) return res.status(400).json({ error: 'All fields are required.' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  const users = readJSON(F_USERS) || [];
  if (users.find(u => u.email.toLowerCase() === email.toLowerCase().trim()))
    return res.status(409).json({ error: 'An account with this email already exists.' });
  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: `user_${Date.now()}`,
    name: name.trim(),
    email: email.toLowerCase().trim(),
    passwordHash: hash(password, salt),
    salt,
    role: 'client',
    createdAt: new Date().toISOString()
  };
  users.push(user); writeJSON(F_USERS, users);
  const sid = makeSid();
  sessions.set(sid, { userId:user.id, name:user.name, email:user.email, role:user.role, expiresAt: Date.now()+604800000 });
  setCookie(res, sid);
  res.json({ success:true, user:{ id:user.id, name:user.name, email:user.email, role:user.role } });
});

app.post('/api/auth/logout', (req, res) => {
  const sid = req.cookies.sessionId;
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', 'sessionId=; Path=/; HttpOnly; Max-Age=0');
  res.json({ success: true });
});

// ── SLOTS ─────────────────────────────────────────────────────────────────────
app.get('/api/slots', (req, res) => res.json(generateSlots()));

// ── BOOKINGS ──────────────────────────────────────────────────────────────────
app.post('/api/bookings', (req, res) => {
  const { date, time, duration, name, email, phone, location, address } = req.body;
  if (!date||!time||!duration||!name||!email||!phone||!location)
    return res.status(400).json({ error: 'Please fill in all required fields.' });
  if (location==='own' && !address?.trim())
    return res.status(400).json({ error: 'Please enter your pool address.' });
  const blocked = readJSON(F_BLOCK)||[];
  if (blocked.includes(date))
    return res.status(400).json({ error: 'This date is no longer available.' });
  const bookings = readJSON(F_BOOK)||[];
  const key = `${date}|${time}|${duration}`;
  if (bookings.some(b => `${b.date}|${b.time}|${b.duration}`===key))
    return res.status(409).json({ error: 'This slot was just booked. Please choose another.' });
  const session = getSession(req);
  const booking = {
    id: `BK${Date.now()}`,
    date, time, duration: Number(duration),
    name: name.trim(), email: email.trim(), phone: phone.trim(),
    location,
    address: location==='instructor' ? '67 Ridge Drive, Toronto, Ontario' : address.trim(),
    price: Number(duration)===30 ? 40 : 60,
    userId: session?.userId || null,
    createdAt: new Date().toISOString()
  };
  bookings.push(booking); writeJSON(F_BOOK, bookings);
  res.json({ success:true, booking });
});

// ── MY BOOKINGS ───────────────────────────────────────────────────────────────
app.get('/api/my-bookings', requireAuth, (req, res) => {
  const bookings = readJSON(F_BOOK)||[];
  res.json(bookings.filter(b => b.userId===req.session.userId).sort((a,b) => new Date(a.date)-new Date(b.date)));
});

// ── INSTRUCTOR AVAILABILITY ───────────────────────────────────────────────────
app.get('/api/instructor/blocked', (req, res) => res.json(readJSON(F_BLOCK)||[]));

app.post('/api/instructor/blocked', requireInstructor, (req, res) => {
  const { date, blocked } = req.body;
  if (!date) return res.status(400).json({ error: 'Date required.' });
  let dates = readJSON(F_BLOCK)||[];
  dates = blocked ? [...new Set([...dates, date])] : dates.filter(d=>d!==date);
  writeJSON(F_BLOCK, dates);
  res.json({ success:true, blocked: dates });
});

// ── ADMIN (instructor-only) ───────────────────────────────────────────────────
app.get('/api/admin/bookings', requireInstructor, (req, res) => {
  res.json((readJSON(F_BOOK)||[]).sort((a,b)=>new Date(a.date)-new Date(b.date)));
});
app.delete('/api/admin/bookings/:id', requireInstructor, (req, res) => {
  writeJSON(F_BOOK, (readJSON(F_BOOK)||[]).filter(b=>b.id!==req.params.id));
  res.json({ success:true });
});

// ── START ─────────────────────────────────────────────────────────────────────
init();
app.listen(PORT, () => {
  console.log(`🏊‍♂️  Swimming Lessons — http://localhost:${PORT}`);
  console.log(`📅  Instructor portal — http://localhost:${PORT}/instructor.html`);
});
