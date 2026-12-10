'use strict';
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---------- Ayarlar ----------
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || '';
const SITE_URL = (process.env.SITE_URL || '').replace(/\/+$/, '');
const list = (v) => (v || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
const ADMINS = list(process.env.ADMIN_EMAILS);
const POSTERS = list(process.env.EVENT_POSTERS);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');

if (JWT_SECRET.length < 16) {
  console.error('XETA: JWT_SECRET teyin olunmayib (en azi 32 simvol olmalidir).');
  process.exit(1);
}

// ---------- Baza ----------
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'aztugram.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  code_hash TEXT,
  code_expires INTEGER,
  reset_hash TEXT,
  reset_expires INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  category TEXT NOT NULL,
  text TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS likes (
  post_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  PRIMARY KEY (post_id, user_id)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  date TEXT,
  location TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS friendships (
  user_low INTEGER NOT NULL,
  user_high INTEGER NOT NULL,
  requester_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_low, user_high)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER NOT NULL,
  to_id INTEGER NOT NULL,
  text TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  read_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(from_id, to_id, id);
CREATE INDEX IF NOT EXISTS idx_msg_to ON messages(to_id, read_at);
`);

// Kohne bazaya yeni sutunlar elave olunur (movcud melumatlar silinmir)
const userCols = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
const addCol = (name, def) => {
  if (!userCols.includes(name)) db.exec(`ALTER TABLE users ADD COLUMN ${name} ${def}`);
};
addCol('badge', 'INTEGER NOT NULL DEFAULT 0'); // mavi tesdiq nisani
addCol('points', 'INTEGER NOT NULL DEFAULT 0'); // reyting xali
addCol('ref_code', 'TEXT'); // devet kodu
addCol('referred_by', 'INTEGER'); // kimin linki ile gelib
addCol('ref_awarded_at', 'INTEGER'); // devet xali verilib
addCol('token_version', 'INTEGER NOT NULL DEFAULT 0'); // sifre deyisende kohne tokenler etibarsiz olur
addCol('code_attempts', 'INTEGER NOT NULL DEFAULT 0'); // tesdiq kodu ucun sehv cehdler
addCol('name_key', 'TEXT'); // unikal istifadeci adi ucun normallasdirilmis acar
addCol('name_changed_at', 'INTEGER'); // ad ayda bir defe deyisile biler
addCol('notice_read', 'INTEGER NOT NULL DEFAULT 0'); // tesekkur mesaji oxunubmu (bir defe gosterilir)
db.exec(`
CREATE TABLE IF NOT EXISTS point_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  delta INTEGER NOT NULL,
  reason TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_point_log_time ON point_log(created_at, user_id);
CREATE TABLE IF NOT EXISTS tree_decos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  author_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  slot INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (owner_id, author_id),
  UNIQUE (owner_id, slot)
);
CREATE TABLE IF NOT EXISTS tree_decos_v2 (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  author_id INTEGER,
  guest_name TEXT,
  guest_key TEXT,
  kind TEXT NOT NULL,
  slot INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (owner_id, slot)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_td2_author ON tree_decos_v2(owner_id, author_id) WHERE author_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_td2_guest ON tree_decos_v2(owner_id, guest_key) WHERE guest_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS game_items (
  user_id INTEGER NOT NULL,
  game TEXT NOT NULL,
  item TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, game, item)
);
`);
// AzTree: qonaqlar da bezek asa bilsin deye yeni cedvele kecid (kohne bezekler bir defe kocurulur)
if (!db.prepare('SELECT 1 FROM tree_decos_v2 LIMIT 1').get() && db.prepare('SELECT 1 FROM tree_decos LIMIT 1').get()) {
  db.exec('INSERT OR IGNORE INTO tree_decos_v2 (owner_id,author_id,kind,slot,created_at) SELECT owner_id,author_id,kind,slot,created_at FROM tree_decos');
}
// Kohne devet xallari heftelik reytinq ucun jurnala bir defe kocurulur
if (!db.prepare('SELECT 1 FROM point_log LIMIT 1').get()) {
  db.transaction(() => {
    const ins = db.prepare("INSERT INTO point_log (user_id,delta,reason,created_at) VALUES (?,5,'ref',?)");
    for (const u of db.prepare('SELECT id, referred_by, ref_awarded_at FROM users WHERE ref_awarded_at IS NOT NULL AND referred_by IS NOT NULL').all()) {
      ins.run(u.id, u.ref_awarded_at);
      ins.run(u.referred_by, u.ref_awarded_at);
    }
  })();
}
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_ref ON users(ref_code)');
db.exec('CREATE INDEX IF NOT EXISTS idx_users_points ON users(points DESC)');
const newRefCode = () => crypto.randomBytes(6).toString('base64url');
for (const u of db.prepare('SELECT id FROM users WHERE ref_code IS NULL').all()) {
  db.prepare('UPDATE users SET ref_code=? WHERE id=?').run(newRefCode(), u.id);
}

// ---------- Email ----------
const mailer = process.env.SMTP_USER && process.env.SMTP_PASS
  ? nodemailer.createTransport({
      service: 'gmail',
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    })
  : null;

async function sendMail(to, subject, text) {
  if (!mailer) {
    console.log(`[EMAIL YOXDUR] ${to} | ${subject} | ${text}`);
    return false;
  }
  await mailer.sendMail({ from: `AZTUGRAM <${process.env.SMTP_USER}>`, to, subject, text });
  return true;
}

// ---------- Kompakt funksiyalar ----------
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 12);
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const now = () => Date.now();
const isEmail = (s) => typeof s === 'string' && s.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const clean = (s, max) => String(s || '').trim().slice(0, max);
const roleOf = (email) => (ADMINS.includes(email) ? 'admin' : POSTERS.includes(email) ? 'poster' : 'user');
const canPostEvents = (email) => ADMINS.includes(email) || POSTERS.includes(email);
// Tokende yalniz id ve versiya saxlanilir (email/ad tokende gorunmur)
const signToken = (u) => jwt.sign({ id: u.id, v: u.token_version || 0 }, JWT_SECRET, { expiresIn: '7d', algorithm: 'HS256' });
const verifyToken = (t) => jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
const publicUser = (u) => ({
  id: u.id,
  name: u.name,
  email: u.email,
  role: roleOf(u.email),
  isAdmin: ADMINS.includes(u.email),
  canPostEvents: canPostEvents(u.email),
  badge: !!u.badge,
  points: u.points || 0,
  refCode: u.ref_code || '',
  nameNextChange: u.name_changed_at ? u.name_changed_at + NAME_CHANGE_GAP : 0,
  notice: !u.notice_read,
});
const NAME_CHANGE_GAP = 30 * 864e5; // ad ayda (30 gun) bir defe deyisile biler
// Basqalarina gosterilen melumat (email gizlidir)
const otherUser = (u) => ({ id: u.id, name: u.name, badge: !!u.badge });
const sameHash = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Devet (referral): yeni istifadeci emailini tesdiqleyende her ikisine 5 xal
const REF_POINTS = 5;
const awardReferral = db.transaction((userId) => {
  const u = db.prepare('SELECT id, referred_by, ref_awarded_at, verified FROM users WHERE id=?').get(userId);
  if (!u || !u.verified || !u.referred_by || u.ref_awarded_at) return;
  const ref = db.prepare('SELECT id, verified FROM users WHERE id=?').get(u.referred_by);
  if (!ref || !ref.verified || ref.id === u.id) return;
  db.prepare('UPDATE users SET ref_awarded_at=? WHERE id=?').run(now(), u.id); // bir defe (devet xalina gunluk limit yoxdur)
  db.prepare('UPDATE users SET points=points+? WHERE id IN (?,?)').run(REF_POINTS, u.id, ref.id);
  const log = db.prepare("INSERT INTO point_log (user_id,delta,reason,created_at) VALUES (?,?,'ref',?)");
  log.run(u.id, REF_POINTS, now());
  log.run(ref.id, REF_POINTS, now());
});
// Hefte Baki vaxti ile bazar ertesi 00:00-da baslayir
const BAKU = 4 * 36e5;
const weekStart = (t) => {
  const d = new Date(t + BAKU);
  const day = (d.getUTCDay() + 6) % 7;
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - day * 864e5 - BAKU;
};
const fail = (res, code, msg, extra) => res.status(code).json({ error: msg, message: msg, ...(extra || {}) });

// Qadagan olunmus istifadeci adlari (admin, support ve s.). Ad normallasdirilir ki,
// "Admin", "adm1n", "a d m i n", "аdmin" (kiril a) kimi variantlar da tutulsun.
const RESERVED_CONTAINS = ['admin', 'moderator', 'aztugram', 'support', 'official', 'staff'];
const RESERVED_EXACT = ['root', 'mod', 'system', 'help', 'owner', 'sysop'];
const HOMOGLYPH = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'і': 'i' };
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };
function normName(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/[аеорсхі]/g, (c) => HOMOGLYPH[c])
    .replace(/ə/g, 'e').replace(/ı/g, 'i').replace(/ö/g, 'o').replace(/ü/g, 'u').replace(/ş/g, 's').replace(/ç/g, 'c').replace(/ğ/g, 'g')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[0134577@$]/g, (c) => LEET[c] || c)
    .replace(/[^a-z]/g, '');
}
const isReservedName = (name) => {
  const n = normName(name);
  return RESERVED_EXACT.includes(n) || RESERVED_CONTAINS.some((w) => n.includes(w));
};

// ---------- Unikal istifadeci adi ----------
// Boyuk-kicik herf FERQLIDIR: "Ali" ve "ali" ayri adlardir.
// Amma "Ali" ile "Аli" (kiril A) ve artiq bosluqlar eyni sayilir ki, basqasini teqlid etmek olmasin.
const NAME_HOMO = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'і': 'i', 'у': 'y', 'к': 'k', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'У': 'Y' };
const nameKey = (s) =>
  String(s || '')
    .normalize('NFKC')
    .replace(/[​-‏⁠﻿­]/g, '') // gorunmeyen simvollar
    .replace(/[аеорсхіукАВЕКМНОРСТХІУ]/g, (c) => NAME_HOMO[c])
    .replace(/\s+/g, ' ')
    .trim();
const NAME_TAKEN = 'Bu ad artıq istifadə olunur. Başqa ad seç.';
const isNameKeyConflict = (e) => e && e.code === 'SQLITE_CONSTRAINT_UNIQUE' && /name_key/.test(e.message);

// Kohne bazada eyni adli hesablar varsa: tesdiqlenmis ve en kohne hesab adini saxlayir,
// digerlerinin adina reqem elave olunur ("Ali" -> "Ali 2"). Sonra ad unikal indeksle qorunur.
const fixDuplicateNames = db.transaction(() => {
  const taken = new Set();
  const rows = db.prepare('SELECT id, name, name_key FROM users ORDER BY verified DESC, id ASC').all();
  for (const u of rows) {
    let name = u.name;
    let key = nameKey(name);
    let n = 2;
    while (taken.has(key)) {
      name = `${u.name.slice(0, 55)} ${n++}`;
      key = nameKey(name);
    }
    taken.add(key);
    if (name !== u.name) {
      db.prepare('UPDATE users SET name=? WHERE id=?').run(name, u.id);
      db.prepare('UPDATE posts SET author=? WHERE user_id=?').run(name, u.id);
      db.prepare('UPDATE events SET author=? WHERE user_id=?').run(name, u.id);
      console.log(`[AD] Tekrar ad deyisdirildi: user ${u.id} -> ${name}`);
    }
    if (u.name_key !== key) db.prepare('UPDATE users SET name_key=? WHERE id=?').run(key, u.id);
  }
});
fixDuplicateNames();
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_name_key ON users(name_key)');

// Ad bosdursa true. Adi 24 saatdan cox tesdiqlenmemis hesab tutursa, o hesab silinir ki, ad "zebt" olunmasin.
function nameFree(key, exceptId, exceptEmail) {
  const h = db.prepare('SELECT id, email, verified, created_at FROM users WHERE name_key=?').get(key);
  if (!h || h.id === exceptId || (exceptEmail && h.email === exceptEmail)) return true;
  if (!h.verified && h.created_at < now() - 864e5) {
    db.prepare('DELETE FROM users WHERE id=?').run(h.id);
    return true;
  }
  return false;
}

// ---------- Moderasiya: soyus, 18+ ve reklam filtri ----------
// Metn normallasdirilir ki, "S1KT1R", "s.i.k.t.i.r", "s i k t i r", "siiiktir", kiril "сука" kimi
// yazilislar da tutulsun. Yeni soz elave etmek ucun asagidaki siyahilara kicik herfle yaz.
const CYR = { а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'j', з: 'z', и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'x', ц: 'c', ч: 'ch', ш: 'sh', щ: 'sh', ъ: '', ы: 'i', ь: '', э: 'e', ю: 'yu', я: 'ya', і: 'i', ә: 'e', ү: 'u', ө: 'o', ғ: 'g', ҹ: 'c', һ: 'h' };
const CYR_LOOK = { а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', х: 'x', у: 'y', к: 'k', і: 'i' }; // oxsar herfler
const MOD_LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's', '!': 'i', '|': 'i' };
const azFold = (s) =>
  s.replace(/ə/g, 'e').replace(/ı/g, 'i').replace(/ö/g, 'o').replace(/ü/g, 'u').replace(/ş/g, 's').replace(/ç/g, 'c').replace(/ğ/g, 'g')
    .normalize('NFKD').replace(/[̀-ͯ]/g, '');
const squeeze = (w) => w.replace(/(.)\1+/g, '$1'); // "siiiik" -> "sik"
const baseText = (s) =>
  String(s || '').normalize('NFKC').replace(/[​-‏⁠﻿­]/g, '').toLowerCase().replace(/̇/g, '');
// Sozlere bol: her soz ucun herf formasi + original (ş/ö ferqi lazim olan qaydalar ucun)
function wordsOf(text, map) {
  const out = [];
  let singles = '';
  const flush = () => {
    if (singles.length >= 3) out.push({ w: squeeze(singles), raw: singles });
    singles = '';
  };
  for (const raw of text.split(/[\s,;:?()[\]{}"'«»“”\-–—_/\\]+/)) {
    if (!raw) continue;
    let w = raw.replace(/[а-яёәүөғҹһі]/g, (c) => map[c] ?? c);
    w = azFold(w).replace(/[0134578@$!|]/g, (c) => MOD_LEET[c] || c).replace(/[^a-z]/g, '');
    if (!w) continue;
    if (w.length === 1) { singles += w; continue; } // "s i k t i r" -> "siktir"
    flush();
    out.push({ w: squeeze(w), raw: raw.replace(/[^a-zəıöüşçğ]/g, '') });
  }
  flush();
  return out;
}
const sq = (a) => a.map(squeeze);
// 1) Soyusler ve tehqirler (soz bu koklerden biri ile BASLAYIRSA bloklanir)
const BAD_PREFIX = sq([
  'siktir', 'sikdir', 'sikerem', 'sikeyim', 'sikdiyim', 'sikis', 'sikilmis', 'sikim', 'siktig',
  'orospu', 'oruspu', 'qehbe', 'gehbe', 'kahpe', 'fahise', 'qanciq', 'kanciq', 'peyser', 'peyseng', 'pezevenk', 'gotveren', 'gotvere',
  'dalbayob', 'dolbayob', 'dalbaeb', 'dolbaeb', 'amcig', 'amciq', 'amcik', 'aminakoy', 'aminkoy', 'aminizi', 'anavisik', 'anasinisik',
  'yarrak', 'yarraq', 'dassaq', 'dasaq', 'gijdillaq', 'ibne', 'serefsiz', 'namussuz', 'gerizekali', 'eclaf',
  'blyat', 'blyad', 'bliat', 'bljad', 'pizd', 'xuy', 'naxuy', 'nahuy', 'huyovo', 'huesos', 'ebalo', 'eblan', 'ebanat', 'yebat', 'yobany', 'mudak', 'mudil',
  'pidor', 'pidar', 'gandon', 'zalupa', 'shlyuxa', 'shluxa',
  'fuck', 'motherf', 'bitch', 'asshole', 'bastard', 'cunt', 'whore', 'slut', 'nigga', 'faggot', 'shitty', 'bullshit',
]);
// Bu sozlerin icinde kecirse de bloklanir (birlesik yazilislar ucun: "anavisiktir")
const BAD_CONTAINS = sq(['siktir', 'sikdir', 'sikerem', 'sikeyim', 'orospu', 'qehbe', 'amcig', 'amciq', 'amcik', 'pezevenk', 'gotveren', 'dalbayob', 'blyat', 'pizda', 'fuck', 'motherf']);
// Yalniz tam soz kimi (qisa ve basqa menasi ola bilen sozler)
const BAD_EXACT = new Set(sq(['suka', 'suki', 'sucka', 'blet', 'amk', 'aq', 'mk', 'shit', 'dick', 'pussy', 'dildo', 'penis', 'vagina']));
const BAD_RX = [
  /^sik(im|imi|ime|imde|imin|dir|dirin|tir|erem|eyim|esen|ib|is|isi|dim|di|en|er|ecem|eceyem|mek|me|ici|ilen)?$/, // "şikayət", "şik" bloklanmir (asagida)
  /^am(cik|ciq|cig|ina|inakoy\w*|inkoy\w*)$/,
  /^pox(u|a|un|unu|lu|dur|du)?$/,
];
const BAD_RAW_RX = [/^göt(ü|ün|ünü|ünə|ə|dən|də|veren|vərən)?$/, /^piç(lik|in|i)?$/];
// 2) 18+ mezmun
const ADULT_PREFIX = sq(['porn', 'erotik', 'erotic', 'cilpaq', 'escort', 'eskort', 'onlyfans', 'intimxidmet', 'hentai', 'xvideo', 'pornhub', 'sexcam', 'seksxidmet']);
const ADULT_EXACT = new Set(sq(['sex', 'sexy', 'xxx', 'nude', 'nudes', 'intim', 'seks', 'seksi', 'seksual', 'seksuallig', 'seksualliq', 'nsfw']));
const ADULT_RX = [/(^|[^\d])18\s*\+/, /\b(18|21)\s*yas(dan)?\s*yuxari/];
// 3) Reklam (yalniz divar paylasimlarinda)
const AD_PREFIX = sq(['reklam', 'satilir', 'satiram', 'satiriq', 'satisa', 'endirim', 'kampaniya', 'sifaris', 'promokod', 'promocode', 'kazino', 'casino', 'mostbet', 'ixbet', 'pinup', 'stavka', 'bahis', 'takipci', 'izleyici', 'followers', 'abunecil']);
const AD_EXACT = new Set(sq(['bet', 'promo']));
const AD_PHRASES = ['pul qazan', 'abune ol', 'abone ol', 'dm yaz', 'direct yaz', 'directe yaz', 'linke kec', 'linke daxil', 'biodaki link', 'bioda link', 'gunde azn', 'evden is', 'evde isle'];
const AD_TLD = 'com|net|org|ru|info|xyz|shop|store|io|me|link|site|online|top|tk|ly|gl|gg|biz|club|app|pro|az|tr|uk|us|de|co|tv|cc|ws|su|kz|ua|by|ge|website|space|live|fun|click';
const URL_RX = new RegExp(`(?:https?:\\/\\/)?(?:www\\.)?((?:[a-z0-9-]+\\.)+(?:${AD_TLD}))(?![a-z0-9-])(?:\\/[^\\s]*)?`, 'gi');
const ALLOWED_HOSTS = ['aztu.edu.az', 'aztugram.website'];
const MOD_MSG = {
  bad: 'Yazında söyüş və ya təhqiredici söz var. Zəhmət olmasa, hörmətli dil istifadə et.',
  adult: '18+ məzmun paylaşmaq qadağandır.',
  ad: 'Reklam, link, telefon nömrəsi və satış elanı paylaşmaq qadağandır.',
};
// Netice: { ok: true } ve ya { ok: false, reason, message }
function checkText(text, { ads = false } = {}) {
  const base = baseText(text);
  const lists = [wordsOf(base, CYR), wordsOf(base, CYR_LOOK)];
  const folded = azFold(base);
  const no = (reason) => ({ ok: false, reason, message: MOD_MSG[reason] });
  for (const words of lists) {
    for (const { w, raw } of words) {
      if (raw.startsWith('ş') && w.startsWith('sik')) continue; // "şik", "şikayət" kimi normal sozler
      if (BAD_EXACT.has(w) || BAD_PREFIX.some((r) => w.startsWith(r)) || BAD_CONTAINS.some((r) => w.includes(r))) return no('bad');
      if (BAD_RX.some((rx) => rx.test(w)) && !raw.startsWith('ş')) return no('bad'); // "şik" (qəşəng) icazəlidir
      if (BAD_RAW_RX.some((rx) => rx.test(raw))) return no('bad');
      if (ADULT_EXACT.has(w) || ADULT_PREFIX.some((r) => w.startsWith(r))) return no('adult');
      if (ads && (AD_EXACT.has(w) || AD_PREFIX.some((r) => w.startsWith(r)))) return no('ad');
    }
  }
  if (ADULT_RX.some((rx) => rx.test(folded))) return no('adult');
  if (ads) {
    if (AD_PHRASES.some((p) => folded.includes(p))) return no('ad');
    for (const m of folded.matchAll(URL_RX)) {
      const host = m[1].toLowerCase();
      if (!ALLOWED_HOSTS.some((h) => host === h || host.endsWith('.' + h))) return no('ad');
    }
    // telefon nomresi (9 ve daha cox reqem)
    for (const m of folded.matchAll(/\+?\d[\d\s().-]{7,}\d/g)) if (m[0].replace(/\D/g, '').length >= 9) return no('ad');
  }
  return { ok: true };
}

async function sendVerifyCode(user) {
  // 60 saniyede bir defeden tez kod gonderilmir (spam ve brute-force qarsisi)
  if (user.code_hash && user.code_expires && user.code_expires - 14 * 60 * 1000 > now()) return true;
  const code = String(crypto.randomInt(100000, 1000000));
  db.prepare('UPDATE users SET code_hash=?, code_expires=?, code_attempts=0 WHERE id=?').run(sha(code), now() + 15 * 60 * 1000, user.id);
  return sendMail(user.email, 'AZTUGRAM təsdiq kodu', `Salam ${user.name},\n\nTəsdiq kodun: ${code}\nKod 15 dəqiqə etibarlıdır.`);
}

// ---------- App ----------
const app = express();

app.set('trust proxy', 1);

// ---------- Origin guard ----------
// Yalniz Cloudflare-den gelen sorgulari qebul edir (Cloudflare her sorguya
// X-Origin-Secret basligi elave edir). Azure-da ORIGIN_SECRET teyin olunmalidir.
// ORIGIN_GUARD_MODE=log   -> yalniz xeberdarliq yazir, bloklamir
// ORIGIN_GUARD_MODE=block -> basliq duz deyilse 403 verir
const ORIGIN_SECRET = process.env.ORIGIN_SECRET || '';
const GUARD_BLOCK = process.env.ORIGIN_GUARD_MODE === 'block';
const sameSecret = (a, b) => crypto.timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
if (!ORIGIN_SECRET) {
  console.warn('XEBERDARLIQ: ORIGIN_SECRET teyin olunmayib, origin guard sondurulub.');
}
app.use((req, res, next) => {
  if (!ORIGIN_SECRET) return next();
  if (req.path === '/api/health') return next(); // Azure health check ucun
  const ok = sameSecret(req.get('x-origin-secret') || '', ORIGIN_SECRET);
  req.fromCloudflare = ok;
  if (ok) return next();
  console.warn('Origin guard mismatch:', req.method, req.path);
  if (GUARD_BLOCK) return res.status(403).type('text/plain').send('Forbidden');
  next();
});

// Real istifadeci IP-si: yalniz yoxlanmis Cloudflare sorgularinda CF-Connecting-IP istifade olunur
const clientIp = (req) => (req.fromCloudflare && req.get('cf-connecting-ip')) || req.ip;

// ---------- Təmir (maintenance) rejimi ----------
// Azure-da MAINTENANCE=true olanda sayt səhifələri təmir səhifəsini göstərir.
// /api işləməyə davam edir. Google və robots faylları açıq qalır.
const MAINTENANCE_OPEN = ['/robots.txt', '/sitemap.xml', '/googlebf696ea274b48d41.html'];
app.use((req, res, next) => {
  if (process.env.MAINTENANCE !== 'true') return next();
  if (req.path.startsWith('/api') || MAINTENANCE_OPEN.includes(req.path)) return next();
  res.set('Retry-After', '3600');
  return res.status(503).sendFile(path.join(__dirname, 'maintenance.html'));
});


// Tehlukesizlik basliqlari + Content-Security-Policy (kenar saytlardan skript yuklenmesinin qarsisini alir)
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://static.cloudflareinsights.com'],
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'", 'https://cloudflareinsights.com'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: [],
      },
    },
    crossOriginEmbedderPolicy: false,
    hsts: { maxAge: 31536000, includeSubDomains: true },
  })
);
app.use((_req, res, next) => {
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  next();
});
// API cavablari brauzer/proksi kesinde saxlanmasin (sexsi mesajlar ve s.)
app.use('/api', (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      if (ALLOWED_ORIGINS.includes(origin.replace(/\/+$/, ''))) return cb(null, true);
      return cb(null, false);
    },
  })
);
app.use(express.json({ limit: '10kb' }));
app.use((req, _res, next) => {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) req.body = {};
  next();
});

const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: clientIp,
});
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: clientIp,
  message: { error: 'Çox cəhd. Bir az sonra yenidən yoxla.', message: 'Çox cəhd. Bir az sonra yenidən yoxla.' },
});
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: clientIp,
  message: { error: 'Bu şəbəkədən çox qeydiyyat cəhdi oldu. Bir az sonra yenidən yoxla.', message: 'Bu şəbəkədən çox qeydiyyat cəhdi oldu. Bir az sonra yenidən yoxla.' },
});
app.use('/api', generalLimiter);

// Istifadeci uzre limitler (auth-dan sonra isleyir)
const userKey = (req) => 'u' + (req.user ? req.user.id : 0);
const msgLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: userKey,
  message: { error: 'Çox tez yazırsan. Bir az gözlə.', message: 'Çox tez yazırsan. Bir az gözlə.' },
});
const friendLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 40,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: userKey,
  message: { error: 'Çox sorğu. Bir az sonra yenidən yoxla.', message: 'Çox sorğu. Bir az sonra yenidən yoxla.' },
});

function userFromReq(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  const p = verifyToken(token);
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(p.id);
  // Sifre yenilenende token_version artir, kohne tokenler isleyir
  if (!u || (p.v || 0) !== (u.token_version || 0) || !u.verified) return null;
  return u;
}
function auth(req, res, next) {
  try {
    const u = userFromReq(req);
    if (!u) return fail(res, 401, 'Daxil ol.');
    req.user = u;
    next();
  } catch {
    return fail(res, 401, 'Daxil ol.');
  }
}
function optionalAuth(req, _res, next) {
  try {
    req.user = userFromReq(req);
  } catch {
    req.user = null;
  }
  next();
}

// ---------- Əsas ----------
// Sayt (frontend) fayllari
['index.html', 'robots.txt', 'sitemap.xml', 'googlebf696ea274b48d41.html'].forEach((f) => {
  app.get(f === 'index.html' ? ['/', '/index.html'] : '/' + f, (_req, res) => res.sendFile(require('path').join(__dirname, f)));
});
app.get('/api/health', (_req, res) => res.json({ ok: true }));

// ---------- Qeydiyyat ----------
app.post('/api/register', registerLimiter, authLimiter, async (req, res) => {
  try {
    const name = clean(req.body.name, 60);
    const email = clean(req.body.email, 120).toLowerCase();
    const password = String(req.body.password || '');
    if (name.length < 2) return fail(res, 400, 'Ad ən azı 2 simvol olmalıdır.');
    if (/[<>\u0000-\u001f]/.test(name)) return fail(res, 400, 'Ad etibarsız simvollar ehtiva edir.');
    // Qadagan adlar (admin, support...). Sayt sahibinin ozunun (ADMIN/POSTER) emaili ucun istisna.
    if (roleOf(email) === 'user' && isReservedName(name)) return fail(res, 400, 'Bu ad istifadə oluna bilməz. Başqa ad seç.');
    if (!checkText(name).ok) return fail(res, 400, 'Bu ad istifadə oluna bilməz: təhqiredici və ya 18+ söz var.');
    if (!isEmail(email)) return fail(res, 400, 'Email düzgün deyil.');
    if (password.length < 6 || password.length > 100) return fail(res, 400, 'Şifrə 6-100 simvol olmalıdır.');

    const existing = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (existing && existing.verified) return fail(res, 409, 'Bu email artıq qeydiyyatdan keçib.');
    // Istifadeci adi unikal olmalidir
    const key = nameKey(name);
    if (!nameFree(key, 0, email)) return fail(res, 409, NAME_TAKEN);

    // Devet linki (?ref=KOD) ile gelibse, devet edeni tap
    const refCode = clean(req.body.ref, 20);
    const referrer = /^[A-Za-z0-9_-]{6,20}$/.test(refCode) ? db.prepare('SELECT id, email, verified FROM users WHERE ref_code=?').get(refCode) : null;
    const referredBy = referrer && referrer.verified && referrer.email !== email ? referrer.id : null;

    const hash = await bcrypt.hash(password, 12);
    let user;
    if (existing) {
      db.prepare('UPDATE users SET name=?, name_key=?, password_hash=?, referred_by=COALESCE(referred_by, ?) WHERE id=?').run(name, key, hash, referredBy, existing.id);
      user = db.prepare('SELECT * FROM users WHERE id=?').get(existing.id);
    } else {
      const r = db
        .prepare('INSERT INTO users (name,name_key,email,password_hash,verified,created_at,ref_code,referred_by) VALUES (?,?,?,?,0,?,?,?)')
        .run(name, key, email, hash, now(), newRefCode(), referredBy);
      user = db.prepare('SELECT * FROM users WHERE id=?').get(r.lastInsertRowid);
    }

    let sent = false;
    try {
      sent = await sendVerifyCode(user);
    } catch (e) {
      console.error('Email xetasi:', e.message);
    }
    if (!sent) {
      // Admin/poster emailleri heç vaxt avtomatik təsdiqlənmir (başqası adından qeydiyyat olmasın)
      if (roleOf(email) !== 'user') return fail(res, 503, 'Email göndərilə bilmədi. Bir az sonra yenidən yoxla.');
      // Email gonderile bilmirse, istifadeci bloklanmasin
      db.prepare('UPDATE users SET verified=1 WHERE id=?').run(user.id);
      user.verified = 1;
      return res.json({ ok: true, needsVerify: false, token: signToken(user), user: publicUser(user) });
    }
    res.json({ ok: true, needsVerify: true, email, message: 'Təsdiq kodu emailinə göndərildi.' });
  } catch (e) {
    if (isNameKeyConflict(e)) return fail(res, 409, NAME_TAKEN); // eyni anda eyni ad yazilibsa
    console.error(e);
    fail(res, 500, 'Server xətası.');
  }
});

app.post('/api/verify', authLimiter, (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase();
  const code = clean(req.body.code, 10);
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !u.code_hash || u.code_expires < now()) return fail(res, 400, 'Kod yanlışdır və ya vaxtı bitib.');
  // 5 sehv cehdden sonra kod etibarsiz olur, yeni kod istenmelidir
  if (u.code_attempts >= 5) {
    db.prepare('UPDATE users SET code_hash=NULL, code_expires=NULL WHERE id=?').run(u.id);
    return fail(res, 400, 'Çox səhv cəhd oldu. Yeni kod istə.');
  }
  if (!sameHash(u.code_hash, sha(code))) {
    db.prepare('UPDATE users SET code_attempts=code_attempts+1 WHERE id=?').run(u.id);
    return fail(res, 400, 'Kod yanlışdır və ya vaxtı bitib.');
  }
  db.prepare('UPDATE users SET verified=1, code_hash=NULL, code_expires=NULL, code_attempts=0 WHERE id=?').run(u.id);
  awardReferral(u.id);
  const fresh = db.prepare('SELECT * FROM users WHERE id=?').get(u.id);
  res.json({ ok: true, token: signToken(fresh), user: publicUser(fresh) });
});

app.post('/api/resend', authLimiter, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (u && !u.verified) await sendVerifyCode(u);
    res.json({ ok: true, message: 'Kod göndərildi.' });
  } catch (e) {
    console.error(e);
    fail(res, 500, 'Email göndərilə bilmədi.');
  }
});

// ---------- Giriş ----------
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    const password = String(req.body.password || '');
    const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    // Email olmasa da eyni muddet gozlenilir ki, hansi emailin qeydiyyatda oldugu bilinmesin
    const ok = u ? await bcrypt.compare(password, u.password_hash) : (await bcrypt.compare(password, DUMMY_HASH), false);
    if (!ok) return fail(res, 401, 'Email və ya şifrə səhvdir.');
    if (!u.verified) {
      try {
        await sendVerifyCode(u);
      } catch (e) {
        console.error(e.message);
      }
      return fail(res, 403, 'Email təsdiqlənməyib. Yeni kod göndərildi.', { needsVerify: true, email });
    }
    res.json({ ok: true, token: signToken(u), user: publicUser(u) });
  } catch (e) {
    console.error(e);
    fail(res, 500, 'Server xətası.');
  }
});

app.get('/api/me', auth, (req, res) => res.json({ ok: true, user: publicUser(req.user) }));

// Istifadeci adini deyisme (unikal olmalidir)
app.post('/api/me/name', auth, friendLimiter, (req, res) => {
  const name = clean(req.body.name, 60);
  if (name === req.user.name) return fail(res, 400, 'Bu, onsuz da sənin adındır.');
  // Ad ayda bir defe deyisile biler
  const next = req.user.name_changed_at ? req.user.name_changed_at + NAME_CHANGE_GAP : 0;
  if (next > now()) {
    const d = new Date(next + BAKU);
    const when = `${String(d.getUTCDate()).padStart(2, '0')}.${String(d.getUTCMonth() + 1).padStart(2, '0')}.${d.getUTCFullYear()}`;
    return fail(res, 429, `Adı ayda yalnız bir dəfə dəyişmək olar. Növbəti dəyişiklik: ${when}.`, { nextChange: next });
  }
  if (name.length < 2) return fail(res, 400, 'Ad ən azı 2 simvol olmalıdır.');
  if (/[<>\u0000-\u001f]/.test(name)) return fail(res, 400, 'Ad etibarsız simvollar ehtiva edir.');
  if (roleOf(req.user.email) === 'user' && isReservedName(name)) return fail(res, 400, 'Bu ad istifadə oluna bilməz. Başqa ad seç.');
  if (!checkText(name).ok) return fail(res, 400, 'Bu ad istifadə oluna bilməz: təhqiredici və ya 18+ söz var.');
  const key = nameKey(name);
  if (!nameFree(key, req.user.id)) return fail(res, 409, NAME_TAKEN);
  try {
    db.transaction(() => {
      db.prepare('UPDATE users SET name=?, name_key=?, name_changed_at=? WHERE id=?').run(name, key, now(), req.user.id);
      db.prepare('UPDATE posts SET author=? WHERE user_id=?').run(name, req.user.id);
      db.prepare('UPDATE events SET author=? WHERE user_id=?').run(name, req.user.id);
    })();
  } catch (e) {
    if (isNameKeyConflict(e)) return fail(res, 409, NAME_TAKEN);
    throw e;
  }
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  res.json({ ok: true, user: publicUser(u), message: 'Adın dəyişdirildi.' });
});

// Tesekkur mesaji: her istifadeciye yalniz bir defe gosterilir
app.post('/api/me/notice', auth, (req, res) => {
  db.prepare('UPDATE users SET notice_read=1 WHERE id=?').run(req.user.id);
  res.json({ ok: true });
});

// ---------- Şifrə yeniləmə ----------
app.post('/api/forgot', authLimiter, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    const u = isEmail(email) ? db.prepare('SELECT * FROM users WHERE email=?').get(email) : null;
    if (u) {
      const token = crypto.randomBytes(32).toString('hex');
      db.prepare('UPDATE users SET reset_hash=?, reset_expires=? WHERE id=?').run(sha(token), now() + 60 * 60 * 1000, u.id);
      const link = `${SITE_URL}/?reset=${token}`;
      try {
        await sendMail(u.email, 'AZTUGRAM şifrə yeniləmə', `Şifrəni yeniləmək üçün linkə bas (1 saat etibarlıdır, bir dəfə işləyir):\n\n${link}\n\nSən istəməmisənsə, bu emaili nəzərə alma.`);
      } catch (e) {
        console.error('Email xetasi:', e.message);
      }
    }
    res.json({ ok: true, message: 'Əgər bu email qeydiyyatdadırsa, link göndərildi.' });
  } catch (e) {
    console.error(e);
    fail(res, 500, 'Server xətası.');
  }
});

app.post('/api/reset', authLimiter, async (req, res) => {
  try {
    const token = clean(req.body.token, 200);
    const password = String(req.body.password || '');
    if (password.length < 6 || password.length > 100) return fail(res, 400, 'Şifrə 6-100 simvol olmalıdır.');
    const u = db.prepare('SELECT * FROM users WHERE reset_hash=?').get(sha(token));
    if (!token || !u || u.reset_expires < now()) return fail(res, 400, 'Link etibarsızdır və ya vaxtı bitib.');
    const hash = await bcrypt.hash(password, 12);
    // token_version artir: kohne butun sessiyalar (oğurlanmış token da) etibarsiz olur
    db.prepare('UPDATE users SET password_hash=?, reset_hash=NULL, reset_expires=NULL, verified=1, token_version=token_version+1 WHERE id=?').run(hash, u.id);
    awardReferral(u.id); // link emaile gelib, yeni email tesdiqlenmis sayilir
    res.json({ ok: true, message: 'Şifrə yeniləndi. İndi daxil ola bilərsən.' });
  } catch (e) {
    console.error(e);
    fail(res, 500, 'Server xətası.');
  }
});

// ---------- Kampus divarı ----------
const CATEGORIES = ['sual', 'elan', 'tapinti', 'tovsiye'];
const normCat = (c) =>
  String(c || '')
    .toLowerCase()
    .replace(/ə/g, 'e').replace(/ı/g, 'i').replace(/ö/g, 'o').replace(/ü/g, 'u').replace(/ş/g, 's').replace(/ç/g, 'c').replace(/ğ/g, 'g');

app.get('/api/posts', optionalAuth, (req, res) => {
  const uid = req.user ? req.user.id : 0;
  // Kateqoriya secilibse yalniz o kateqoriyanin yazilari qaytarilir
  const cat = normCat(req.query.cat);
  const byCat = CATEGORIES.includes(cat);
  const rows = db
    .prepare(
      `SELECT p.*, (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
              (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked,
              COALESCE(u.badge,0) AS badge
       FROM posts p LEFT JOIN users u ON u.id=p.user_id ${byCat ? 'WHERE p.category=?' : ''} ORDER BY p.id DESC LIMIT 100`
    )
    .all(...(byCat ? [uid, cat] : [uid]));
  const isAdmin = req.user && ADMINS.includes(req.user.email);
  res.json(
    rows.map((p) => ({
      id: p.id,
      author: p.author,
      badge: !!p.badge,
      category: p.category,
      text: p.text,
      createdAt: p.created_at,
      likes: p.likes,
      liked: !!p.liked,
      canDelete: !!req.user && (p.user_id === req.user.id || isAdmin),
    }))
  );
});

app.post('/api/posts', auth, (req, res) => {
  const text = clean(req.body.text, 1000);
  let category = normCat(req.body.category);
  if (!CATEGORIES.includes(category)) category = 'sual';
  if (text.length < 2) return fail(res, 400, 'Yazı çox qısadır.');
  // Soyus, 18+ ve reklam qadagandir
  const mod = checkText(text, { ads: true });
  if (!mod.ok) return fail(res, 400, mod.message, { reason: mod.reason });
  const r = db.prepare('INSERT INTO posts (user_id,author,category,text,created_at) VALUES (?,?,?,?,?)').run(req.user.id, req.user.name, category, text, now());
  res.json({ ok: true, id: r.lastInsertRowid });
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const p = db.prepare('SELECT * FROM posts WHERE id=?').get(Number(req.params.id));
  if (!p) return fail(res, 404, 'Tapılmadı.');
  if (p.user_id !== req.user.id && !ADMINS.includes(req.user.email)) return fail(res, 403, 'İcazə yoxdur.');
  db.prepare('DELETE FROM posts WHERE id=?').run(p.id);
  db.prepare('DELETE FROM likes WHERE post_id=?').run(p.id);
  res.json({ ok: true });
});

app.post('/api/posts/:id/like', auth, (req, res) => {
  const id = Number(req.params.id);
  if (!db.prepare('SELECT 1 FROM posts WHERE id=?').get(id)) return fail(res, 404, 'Tapılmadı.');
  const has = db.prepare('SELECT 1 FROM likes WHERE post_id=? AND user_id=?').get(id, req.user.id);
  if (has) db.prepare('DELETE FROM likes WHERE post_id=? AND user_id=?').run(id, req.user.id);
  else db.prepare('INSERT INTO likes (post_id,user_id) VALUES (?,?)').run(id, req.user.id);
  const count = db.prepare('SELECT COUNT(*) AS c FROM likes WHERE post_id=?').get(id).c;
  res.json({ ok: true, liked: !has, likes: count });
});

// ---------- Tədbirlər ----------
app.get('/api/events', optionalAuth, (req, res) => {
  const rows = db.prepare('SELECT e.*, COALESCE(u.badge,0) AS badge FROM events e LEFT JOIN users u ON u.id=e.user_id ORDER BY e.id DESC LIMIT 100').all();
  const isAdmin = req.user && ADMINS.includes(req.user.email);
  res.json(
    rows.map((e) => ({
      id: e.id,
      title: e.title,
      description: e.description,
      date: e.date,
      location: e.location,
      author: e.author,
      badge: !!e.badge,
      createdAt: e.created_at,
      canDelete: !!req.user && (e.user_id === req.user.id || isAdmin),
    }))
  );
});

app.post('/api/events', auth, (req, res) => {
  if (!canPostEvents(req.user.email)) return fail(res, 403, 'Tədbir paylaşmaq icazən yoxdur.');
  const title = clean(req.body.title, 120);
  if (title.length < 3) return fail(res, 400, 'Başlıq çox qısadır.');
  const mod = checkText([title, req.body.description, req.body.location].map((x) => clean(x, 1000)).join(' '));
  if (!mod.ok) return fail(res, 400, mod.message, { reason: mod.reason });
  const r = db
    .prepare('INSERT INTO events (user_id,author,title,description,date,location,created_at) VALUES (?,?,?,?,?,?,?)')
    .run(req.user.id, req.user.name, title, clean(req.body.description, 1000), clean(req.body.date, 60), clean(req.body.location, 120), now());
  res.json({ ok: true, id: r.lastInsertRowid });
});

app.delete('/api/events/:id', auth, (req, res) => {
  const e = db.prepare('SELECT * FROM events WHERE id=?').get(Number(req.params.id));
  if (!e) return fail(res, 404, 'Tapılmadı.');
  if (e.user_id !== req.user.id && !ADMINS.includes(req.user.email)) return fail(res, 403, 'İcazə yoxdur.');
  db.prepare('DELETE FROM events WHERE id=?').run(e.id);
  res.json({ ok: true });
});

// ---------- Admin ----------
app.get('/api/admin/users', auth, (req, res) => {
  if (!ADMINS.includes(req.user.email)) return fail(res, 403, 'İcazə yoxdur.');
  const rows = db.prepare('SELECT id,name,email,verified,created_at,badge,points FROM users ORDER BY id DESC').all();
  res.json(rows.map((u) => ({ id: u.id, name: u.name, email: u.email, verified: !!u.verified, createdAt: u.created_at, badge: !!u.badge, points: u.points || 0 })));
});
// Mavi tesdiq nisanini vermek / geri almaq (yalniz admin)
app.post('/api/admin/users/:id/badge', auth, (req, res) => {
  if (!ADMINS.includes(req.user.email)) return fail(res, 403, 'İcazə yoxdur.');
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !db.prepare('SELECT 1 FROM users WHERE id=?').get(id)) return fail(res, 404, 'Tapılmadı.');
  const on = req.body.badge === true ? 1 : 0;
  db.prepare('UPDATE users SET badge=? WHERE id=?').run(on, id);
  console.log(`[ADMIN] ${req.user.email} -> user ${id} badge=${on}`);
  res.json({ ok: true, badge: !!on });
});

// ---------- Reyting ----------
// Reyting her hefte yenilenir: hefte erzinde en cox xal qazanan 3 nefer ilk 3 yerdedir
const weekTop = (from, to, limit) =>
  db
    .prepare(
      `SELECT u.id, u.name, u.badge, SUM(l.delta) AS pts, MIN(l.created_at) AS first
       FROM point_log l JOIN users u ON u.id=l.user_id
       WHERE l.created_at>=? AND l.created_at<? AND u.verified=1
       GROUP BY u.id HAVING pts>0 ORDER BY pts DESC, first ASC LIMIT ?`
    )
    .all(from, to, limit)
    .map((u, i) => ({ ...otherUser(u), points: u.pts, place: i + 1 }));

app.get('/api/ranking', optionalAuth, (req, res) => {
  const ws = weekStart(now());
  const we = ws + 7 * 864e5;
  const top = weekTop(ws, we, 3);
  const last = weekTop(ws - 7 * 864e5, ws, 3);
  let me = null;
  if (req.user) {
    const p = req.user.points || 0;
    const week = db.prepare('SELECT COALESCE(SUM(delta),0) AS s FROM point_log WHERE user_id=? AND created_at>=? AND created_at<?').get(req.user.id, ws, we).s;
    let place = null;
    if (week > 0) {
      const all = weekTop(ws, we, 100000);
      const i = all.findIndex((u) => u.id === req.user.id);
      place = i >= 0 ? i + 1 : null;
    }
    const invited = db.prepare('SELECT COUNT(*) AS c FROM users WHERE referred_by=? AND verified=1').get(req.user.id).c;
    me = { points: p, week, place, invited, refCode: req.user.ref_code };
  }
  res.json({ ok: true, top, last, weekEnds: we, me });
});

// ---------- AzTUPlay: oyun basi 1 xal ----------
// Qalib gelen oyuna 1 xal verilir (heftelik ve umumi reytinqe yazilir).
// Viktorina suallari ve "Soz tap" sozleri her istifadeciye yalniz bir defe dusur: eyni sual/soz ucun xal tekrar verilmir.
const GAMES = ['quiz', 'word', 'xo', 'memory', 'guess'];
const GAME_DAILY_CAP = 20; // butun oyunlardan birlikde gunde en cox 20 xal (devet xallari bu limite daxil deyil)
const GAME_MIN_GAP = 15 * 1000; // iki xal arasinda en az 15 saniye
const dayStart = (t) => Math.floor((t + BAKU) / 864e5) * 864e5 - BAKU;

app.get('/api/game/seen', auth, (req, res) => {
  const rows = db.prepare("SELECT game, item FROM game_items WHERE user_id=? AND game IN ('quiz','word')").all(req.user.id);
  const seen = { quiz: [], word: [] };
  for (const r of rows) seen[r.game].push(r.item);
  const today = db.prepare("SELECT COALESCE(SUM(delta),0) AS s FROM point_log WHERE user_id=? AND reason LIKE 'game:%' AND created_at>=?").get(req.user.id, dayStart(now())).s;
  res.json({ ok: true, seen, today, cap: GAME_DAILY_CAP });
});

app.post('/api/game/result', auth, friendLimiter, (req, res) => {
  const game = String(req.body.game || '');
  if (!GAMES.includes(game)) return fail(res, 400, 'Oyun tapılmadı.');
  const win = req.body.win === true;
  const items = Array.isArray(req.body.items) ? req.body.items.map(String).filter((x) => /^[a-z0-9]{1,12}$/.test(x)).slice(0, 10) : [];
  if ((game === 'quiz' || game === 'word') && !items.length) return fail(res, 400, 'Məlumat natamamdır.');
  const t = now();
  const result = db.transaction(() => {
    // Bu sual/soz artiq oynanilibmi?
    const old = items.filter((it) => db.prepare('SELECT 1 FROM game_items WHERE user_id=? AND game=? AND item=?').get(req.user.id, game, it));
    const ins = db.prepare('INSERT OR IGNORE INTO game_items (user_id,game,item,created_at) VALUES (?,?,?,?)');
    for (const it of items) ins.run(req.user.id, game, it, t);
    if (!win) return { awarded: false, message: 'Bu dəfə alınmadı. Yenidən cəhd et!' };
    if (old.length) return { awarded: false, message: 'Bu sual və ya söz üçün xal artıq alınıb.' };
    const today = db.prepare("SELECT COALESCE(SUM(delta),0) AS s FROM point_log WHERE user_id=? AND reason LIKE 'game:%' AND created_at>=?").get(req.user.id, dayStart(t)).s;
    if (today >= GAME_DAILY_CAP) return { awarded: false, message: `Bu gün oyunlardan maksimum xalı (${GAME_DAILY_CAP}) toplamısan. Sabah yenə gəl!` };
    const last = db.prepare("SELECT MAX(created_at) AS m FROM point_log WHERE user_id=? AND reason LIKE 'game:%'").get(req.user.id).m || 0;
    if (t - last < GAME_MIN_GAP) return { awarded: false, message: 'Çox tez! Növbəti xal üçün bir neçə saniyə gözlə.' };
    db.prepare('UPDATE users SET points=points+1 WHERE id=?').run(req.user.id);
    db.prepare('INSERT INTO point_log (user_id,delta,reason,created_at) VALUES (?,1,?,?)').run(req.user.id, 'game:' + game, t);
    return { awarded: true, message: 'Qələbə! +1 xal qazandın 🎉', today: today + 1 };
  })();
  const u = db.prepare('SELECT points FROM users WHERE id=?').get(req.user.id);
  res.json({ ok: true, ...result, points: u ? u.points : 0, cap: GAME_DAILY_CAP });
});

// ---------- AzTree: her istifadecinin yeni il agaci ----------
// Agacin linki: /?tree=<ref_code>. Linki acan her daxil olmus istifadeci 1 bezek asa biler.
const TREE_KINDS = ['red', 'gold', 'blue', 'purple', 'silver', 'green', 'star', 'bell', 'candy', 'gift', 'heart', 'snow'];
const TREE_SLOTS = 48;
const treeOwner = (code) => (/^[A-Za-z0-9_-]{6,20}$/.test(code) ? db.prepare('SELECT * FROM users WHERE ref_code=? AND verified=1').get(code) : null);

// Qonaq (qeydiyyatsiz) acari: brauzerde saxlanilan tesadufi kod. Bazada yalniz hash-i saxlanilir.
const guestKey = (k) => (/^[A-Za-z0-9_-]{16,64}$/.test(String(k || '')) ? sha('gk:' + k) : null);
// Agac bezemek limiti: daxil olmusa istifadeciye, qonaqa IP-ye gore
const treeLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => (req.user ? 'u' + req.user.id : 'ip' + clientIp(req)),
  message: { error: 'Çox sorğu. Bir az sonra yenidən yoxla.', message: 'Çox sorğu. Bir az sonra yenidən yoxla.' },
});

app.get('/api/tree/:code', optionalAuth, (req, res) => {
  const owner = treeOwner(String(req.params.code));
  if (!owner) return fail(res, 404, 'Ağac tapılmadı.');
  const gk = guestKey(req.query.gk);
  const decos = db
    .prepare('SELECT d.slot, d.kind, d.author_id, d.guest_name, d.guest_key, d.created_at, u.name, u.badge FROM tree_decos_v2 d LEFT JOIN users u ON u.id=d.author_id WHERE d.owner_id=? ORDER BY d.id')
    .all(owner.id)
    .map((d) => ({
      slot: d.slot,
      kind: d.kind,
      author: d.author_id ? d.name || 'İstifadəçi' : d.guest_name,
      badge: !!d.badge,
      mine: req.user ? d.author_id === req.user.id : !!gk && d.guest_key === gk,
      createdAt: d.created_at,
    }));
  const isOwner = !!req.user && req.user.id === owner.id;
  const mine = decos.some((d) => d.mine);
  res.json({
    ok: true,
    owner: otherUser(owner),
    code: owner.ref_code,
    isOwner,
    canDecorate: !isOwner && !mine && decos.length < TREE_SLOTS,
    decorated: mine,
    slots: TREE_SLOTS,
    decos,
  });
});

// Bezek asmaq ucun qeydiyyat lazim deyil: qonaq adini yazir. Oz agacini qurmaq ucun ise daxil olmaq lazimdir.
app.post('/api/tree/:code/deco', optionalAuth, treeLimiter, (req, res) => {
  const owner = treeOwner(String(req.params.code));
  if (!owner) return fail(res, 404, 'Ağac tapılmadı.');
  if (req.user && owner.id === req.user.id) return fail(res, 400, 'Öz ağacına bəzək asa bilməzsən. Linki dostlarınla paylaş!');
  const kind = String(req.body.kind || '');
  const slot = Number(req.body.slot);
  if (!TREE_KINDS.includes(kind)) return fail(res, 400, 'Bəzək növü düzgün deyil.');
  if (!Number.isInteger(slot) || slot < 0 || slot >= TREE_SLOTS) return fail(res, 400, 'Yer düzgün deyil.');
  let gName = null;
  let gk = null;
  if (!req.user) {
    gk = guestKey(req.body.gk);
    if (!gk) return fail(res, 400, 'Səhifəni yenilə və yenidən cəhd et.');
    gName = clean(req.body.name, 30);
    if (gName.length < 2) return fail(res, 400, 'Adını yaz (ən azı 2 simvol).');
    if (/[<>\u0000-\u001f]/.test(gName)) return fail(res, 400, 'Ad etibarsız simvollar ehtiva edir.');
    if (isReservedName(gName)) return fail(res, 400, 'Bu ad istifadə oluna bilməz. Başqa ad yaz.');
    if (!checkText(gName).ok) return fail(res, 400, 'Bu ad istifadə oluna bilməz: təhqiredici və ya 18+ söz var.');
  }
  try {
    db.prepare('INSERT INTO tree_decos_v2 (owner_id,author_id,guest_name,guest_key,kind,slot,created_at) VALUES (?,?,?,?,?,?,?)').run(
      owner.id,
      req.user ? req.user.id : null,
      gName,
      gk,
      kind,
      slot,
      now()
    );
  } catch (e) {
    if (/author_id|guest_key/.test(String(e.message))) return fail(res, 409, 'Bu ağaca artıq bəzək asmısan. Hər kəs yalnız 1 bəzək asa bilər.');
    if (String(e.message).includes('slot')) return fail(res, 409, 'Bu yer artıq tutulub. Başqa yer seç.');
    throw e;
  }
  res.json({ ok: true, message: 'Bəzəyin ağaca asıldı 🎄' });
});

// ---------- Dostlar ----------
const pairOf = (a, b) => (a < b ? [a, b] : [b, a]);
const getFriendship = (a, b) => db.prepare('SELECT * FROM friendships WHERE user_low=? AND user_high=?').get(...pairOf(a, b));
const areFriends = (a, b) => {
  const f = getFriendship(a, b);
  return !!f && f.status === 'accepted';
};
const relOf = (me, f) => (!f ? 'none' : f.status === 'accepted' ? 'friend' : f.requester_id === me ? 'outgoing' : 'incoming');

// Ada gore axtaris (email hec vaxt gosterilmir)
app.get('/api/users/search', auth, (req, res) => {
  const q = clean(req.query.q, 40);
  if (q.length < 2) return res.json({ ok: true, users: [] });
  const like = '%' + q.replace(/[\\%_]/g, (c) => '\\' + c) + '%';
  const rows = db
    .prepare("SELECT id,name,badge FROM users WHERE verified=1 AND id<>? AND name LIKE ? ESCAPE '\\' ORDER BY badge DESC, name LIMIT 20")
    .all(req.user.id, like);
  res.json({ ok: true, users: rows.map((u) => ({ ...otherUser(u), rel: relOf(req.user.id, getFriendship(req.user.id, u.id)) })) });
});

app.get('/api/friends', auth, (req, res) => {
  const me = req.user.id;
  const rows = db
    .prepare(
      `SELECT f.*, u.id AS uid, u.name, u.badge FROM friendships f
       JOIN users u ON u.id = CASE WHEN f.user_low=? THEN f.user_high ELSE f.user_low END
       WHERE (f.user_low=? OR f.user_high=?) ORDER BY u.name`
    )
    .all(me, me, me);
  const unread = {};
  for (const r of db.prepare('SELECT from_id, COUNT(*) AS c FROM messages WHERE to_id=? AND read_at IS NULL GROUP BY from_id').all(me)) unread[r.from_id] = r.c;
  const friends = [], incoming = [], outgoing = [];
  for (const r of rows) {
    const u = otherUser({ id: r.uid, name: r.name, badge: r.badge });
    if (r.status === 'accepted') friends.push({ ...u, unread: unread[r.uid] || 0 });
    else if (r.requester_id === me) outgoing.push(u);
    else incoming.push(u);
  }
  res.json({ ok: true, friends, incoming, outgoing });
});

// Dostluq teklifi gonder (qarsi teref artiq teklif gonderibse, qebul olunur)
app.post('/api/friends/:id', auth, friendLimiter, (req, res) => {
  const me = req.user.id;
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id === me) return fail(res, 400, 'Sorğu düzgün deyil.');
  if (!db.prepare('SELECT 1 FROM users WHERE id=? AND verified=1').get(id)) return fail(res, 404, 'İstifadəçi tapılmadı.');
  const f = getFriendship(me, id);
  if (f) {
    if (f.status === 'pending' && f.requester_id !== me) {
      db.prepare("UPDATE friendships SET status='accepted' WHERE user_low=? AND user_high=?").run(f.user_low, f.user_high);
      return res.json({ ok: true, rel: 'friend', message: 'Dostluq qəbul olundu.' });
    }
    return res.json({ ok: true, rel: relOf(me, f) });
  }
  const pending = db.prepare("SELECT COUNT(*) AS c FROM friendships WHERE requester_id=? AND status='pending'").get(me).c;
  if (pending >= 50) return fail(res, 429, 'Çox gözləyən dostluq təklifin var.');
  const [lo, hi] = pairOf(me, id);
  db.prepare("INSERT INTO friendships (user_low,user_high,requester_id,status,created_at) VALUES (?,?,?,'pending',?)").run(lo, hi, me, now());
  res.json({ ok: true, rel: 'outgoing', message: 'Dostluq təklifi göndərildi.' });
});

// Teklifi legv et / redd et / dostluqdan cixar
app.delete('/api/friends/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return fail(res, 400, 'Sorğu düzgün deyil.');
  db.prepare('DELETE FROM friendships WHERE user_low=? AND user_high=?').run(...pairOf(req.user.id, id));
  res.json({ ok: true });
});

// ---------- Mesajlar (yalniz dostlar arasinda) ----------
app.get('/api/messages/:id', auth, (req, res) => {
  const me = req.user.id;
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !areFriends(me, id)) return fail(res, 403, 'Yalnız dostlarınla yazışa bilərsən.');
  const after = Math.max(0, Number(req.query.after) || 0);
  const rows = after
    ? db.prepare('SELECT * FROM messages WHERE id>? AND ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?)) ORDER BY id ASC LIMIT 100').all(after, me, id, id, me)
    : db.prepare('SELECT * FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 50').all(me, id, id, me).reverse();
  db.prepare('UPDATE messages SET read_at=? WHERE to_id=? AND from_id=? AND read_at IS NULL').run(now(), me, id);
  res.json({ ok: true, messages: rows.map((m) => ({ id: m.id, mine: m.from_id === me, text: m.text, createdAt: m.created_at })) });
});

app.post('/api/messages/:id', auth, msgLimiter, (req, res) => {
  const me = req.user.id;
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !areFriends(me, id)) return fail(res, 403, 'Yalnız dostlarınla yazışa bilərsən.');
  const text = clean(req.body.text, 500);
  if (!text) return fail(res, 400, 'Mesaj boşdur.');
  const mod = checkText(text); // soyus ve 18+ cat-da da qadagandir
  if (!mod.ok) return fail(res, 400, mod.message, { reason: mod.reason });
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) return fail(res, 400, 'Mesaj etibarsız simvollar ehtiva edir.');
  const r = db.prepare('INSERT INTO messages (from_id,to_id,text,created_at) VALUES (?,?,?,?)').run(me, id, text, now());
  res.json({ ok: true, message: { id: Number(r.lastInsertRowid), mine: true, text, createdAt: now() } });
});
app.get('/api/users', auth, (req, res, next) => {
  req.url = '/api/admin/users';
  app.handle(req, res, next);
});

// ---------- Xəta tutucu ----------
app.use((req, res) => fail(res, 404, 'Tapılmadı.'));
app.use((err, _req, res, _next) => {
  console.error(err);
  fail(res, err.status || 500, err.status === 400 ? 'Sorğu düzgün deyil.' : 'Server xətası.');
});

app.listen(PORT, () => console.log(`AZTUGRAM API ${PORT} portunda işləyir`));
