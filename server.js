require('dotenv').config();
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();

// Supabase client
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// Middleware
app.use(cors({
  origin: [process.env.FRONTEND_URL, 'http://localhost:3001', 'http://127.0.0.1:5500'],
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Uploads folder
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
app.use('/uploads', express.static(uploadsDir));

// Rate limiting
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });
app.use('/api/', limiter);

// Multer for photo uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => cb(null, `${Date.now()}-${Math.random().toString(36).substr(2,9)}${path.extname(file.originalname)}`)
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/jpg'];
    cb(null, allowed.includes(file.mimetype));
  }
});

// ─── AUTH MIDDLEWARE ────────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Token nahi mila' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalid hai' });
  }
}

function adminMiddleware(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const user = jwt.verify(token, process.env.JWT_SECRET);
    if (!user.is_admin) return res.status(403).json({ error: 'Admin access chahiye' });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'Token invalid' });
  }
}

// ─── AUTH ROUTES ────────────────────────────────────────────────────

// Register
app.post('/api/auth/register', upload.single('photo'), async (req, res) => {
  try {
    const { name, age, city, bio, phone, password, gender, purposes } = req.body;
    if (!name || !age || !city || !phone || !password || !gender) {
      return res.status(400).json({ error: 'Saare required fields bharo' });
    }
    if (parseInt(age) < 18) return res.status(400).json({ error: 'Sirf 18+ allowed hai' });

    // Check duplicate phone
    const { data: existing } = await supabase.from('users').select('id').eq('phone', phone).single();
    if (existing) return res.status(400).json({ error: 'Ye phone number already registered hai' });

    const hashedPassword = await bcrypt.hash(password, 10);
    const photoUrl = req.file ? `/uploads/${req.file.filename}` : null;
    const purposesArr = typeof purposes === 'string' ? JSON.parse(purposes) : (purposes || []);

    const { data, error } = await supabase.from('users').insert({
      name, age: parseInt(age), city, bio, phone,
      password: hashedPassword,
      gender, purposes: purposesArr,
      photo_url: photoUrl,
      status: 'pending',
      coins: 0,
      is_verified: false,
      is_premium: false,
      is_admin: false
    }).select().single();

    if (error) throw error;
    res.json({ message: 'Registration successful! Admin approve karega.', userId: data.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || 'Server error' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone, password } = req.body;
    if (!phone || !password) return res.status(400).json({ error: 'Phone aur password dono chahiye' });

    // Admin check
    if (phone === 'admin' && password === process.env.ADMIN_PASSWORD) {
      const token = jwt.sign({ id: 'admin', is_admin: true, name: 'Admin' }, process.env.JWT_SECRET, { expiresIn: '30d' });
      return res.json({ token, user: { id: 'admin', name: 'Admin', is_admin: true } });
    }

    const { data: user, error } = await supabase.from('users').select('*').eq('phone', phone).single();
    if (error || !user) return res.status(400).json({ error: 'Phone number registered nahi hai' });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ error: 'Password galat hai' });

    if (user.status === 'pending') return res.status(403).json({ error: 'Profile pending hai. Admin approve karne ka wait karo.' });
    if (user.status === 'rejected') return res.status(403).json({ error: 'Profile reject kar di gayi hai.' });

    const token = jwt.sign({ id: user.id, is_admin: false, name: user.name }, process.env.JWT_SECRET, { expiresIn: '30d' });
    const { password: _, ...safeUser } = user;
    res.json({ token, user: safeUser });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get current user
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  if (req.user.is_admin) return res.json({ user: { id: 'admin', name: 'Admin', is_admin: true } });
  const { data, error } = await supabase.from('users').select('id,name,age,city,bio,phone,gender,purposes,photo_url,status,coins,is_verified,is_premium').eq('id', req.user.id).single();
  if (error) return res.status(404).json({ error: 'User nahi mila' });
  res.json({ user: data });
});

// ─── PROFILES ROUTES ────────────────────────────────────────────────

// Get approved profiles (with filters)
app.get('/api/profiles', async (req, res) => {
  try {
    const { gender, purpose, city, search, page = 1, limit = 20 } = req.query;
    let query = supabase.from('users')
      .select('id,name,age,city,bio,gender,purposes,photo_url,is_verified,is_premium,status')
      .eq('status', 'approved')
      .eq('is_admin', false)
      .order('is_premium', { ascending: false })
      .order('created_at', { ascending: false })
      .range((page - 1) * limit, page * limit - 1);

    if (gender) query = query.eq('gender', gender);
    if (city) query = query.ilike('city', `%${city}%`);
    if (search) query = query.ilike('name', `%${search}%`);

    const { data, error } = await query;
    if (error) throw error;

    let profiles = data;
    if (purpose) profiles = profiles.filter(p => p.purposes?.includes(purpose));

    res.json({ profiles });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── COINS & CONTACT UNLOCK ─────────────────────────────────────────

// Unlock contact (costs 10 coins)
app.post('/api/profiles/:id/unlock', authMiddleware, async (req, res) => {
  try {
    if (req.user.is_admin) {
      const { data: target } = await supabase.from('users').select('phone,name').eq('id', req.params.id).single();
      return res.json({ phone: target.phone, name: target.name });
    }

    // Check if already unlocked
    const { data: existing } = await supabase.from('unlocked_contacts')
      .select('id').eq('user_id', req.user.id).eq('target_id', req.params.id).single();
    if (existing) {
      const { data: target } = await supabase.from('users').select('phone,name').eq('id', req.params.id).single();
      return res.json({ phone: target.phone, name: target.name, already_unlocked: true });
    }

    // Check coins
    const { data: user } = await supabase.from('users').select('coins').eq('id', req.user.id).single();
    if (!user || user.coins < 10) return res.status(400).json({ error: 'Coins kam hain! Pehle coins kharido.' });

    // Deduct coins
    await supabase.from('users').update({ coins: user.coins - 10 }).eq('id', req.user.id);

    // Record unlock
    await supabase.from('unlocked_contacts').insert({ user_id: req.user.id, target_id: req.params.id });

    // Log transaction
    await supabase.from('transactions').insert({ user_id: req.user.id, type: 'spend', amount: 10, note: `Contact unlock: ${req.params.id}` });

    const { data: target } = await supabase.from('users').select('phone,name').eq('id', req.params.id).single();
    res.json({ phone: target.phone, name: target.name });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── PAYMENT / UPI ROUTES ───────────────────────────────────────────

// User submits payment request
app.post('/api/payments/request', authMiddleware, async (req, res) => {
  try {
    const { pack_type, amount, coins, utr_number, screenshot_url } = req.body;
    if (!pack_type || !amount || !coins || !utr_number) {
      return res.status(400).json({ error: 'Saari details bharo' });
    }

    const { data, error } = await supabase.from('payment_requests').insert({
      user_id: req.user.id,
      pack_type, amount: parseFloat(amount), coins: parseInt(coins),
      utr_number, screenshot_url,
      status: 'pending'
    }).select().single();

    if (error) throw error;
    res.json({ message: 'Payment request submit ho gaya! Admin verify karega.', id: data.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Upload payment screenshot
app.post('/api/payments/screenshot', authMiddleware, upload.single('screenshot'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Screenshot upload karo' });
  res.json({ url: `/uploads/${req.file.filename}` });
});

// ─── ADMIN ROUTES ───────────────────────────────────────────────────

// Get all pending profiles
app.get('/api/admin/pending', adminMiddleware, async (req, res) => {
  const { data, error } = await supabase.from('users')
    .select('id,name,age,city,bio,phone,gender,purposes,photo_url,created_at')
    .eq('status', 'pending').eq('is_admin', false)
    .order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json({ users: data });
});

// Approve profile
app.post('/api/admin/approve/:id', adminMiddleware, async (req, res) => {
  const { data, error } = await supabase.from('users')
    .update({ status: 'approved', coins: 10 }).eq('id', req.params.id).select('name').single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: `${data.name} approved! 10 welcome coins diye.` });
});

// Reject profile
app.post('/api/admin/reject/:id', adminMiddleware, async (req, res) => {
  await supabase.from('users').update({ status: 'rejected' }).eq('id', req.params.id);
  res.json({ message: 'Profile reject kar diya' });
});

// Delete profile
app.delete('/api/admin/user/:id', adminMiddleware, async (req, res) => {
  await supabase.from('users').delete().eq('id', req.params.id);
  res.json({ message: 'User delete kar diya' });
});

// Give VIP
app.post('/api/admin/vip/:id', adminMiddleware, async (req, res) => {
  await supabase.from('users').update({ is_premium: true, is_verified: true }).eq('id', req.params.id);
  res.json({ message: 'VIP badge de diya!' });
});

// Revoke access
app.post('/api/admin/revoke/:id', adminMiddleware, async (req, res) => {
  await supabase.from('users').update({ status: 'pending' }).eq('id', req.params.id);
  res.json({ message: 'Access revoke kar diya' });
});

// Get all approved users
app.get('/api/admin/users', adminMiddleware, async (req, res) => {
  const { data } = await supabase.from('users')
    .select('id,name,age,city,gender,purposes,coins,is_verified,is_premium,status,created_at')
    .eq('is_admin', false).order('created_at', { ascending: false });
  res.json({ users: data });
});

// Get pending payments
app.get('/api/admin/payments', adminMiddleware, async (req, res) => {
  const { data } = await supabase.from('payment_requests')
    .select('*, users(name, phone)').eq('status', 'pending')
    .order('created_at', { ascending: false });
  res.json({ payments: data });
});

// Approve payment
app.post('/api/admin/payments/:id/approve', adminMiddleware, async (req, res) => {
  try {
    const { data: payment } = await supabase.from('payment_requests')
      .select('*').eq('id', req.params.id).single();
    if (!payment) return res.status(404).json({ error: 'Payment request nahi mila' });

    // Add coins to user
    const { data: user } = await supabase.from('users').select('coins').eq('id', payment.user_id).single();
    await supabase.from('users').update({ coins: (user.coins || 0) + payment.coins }).eq('id', payment.user_id);

    // Update payment status
    await supabase.from('payment_requests').update({ status: 'approved' }).eq('id', req.params.id);

    // Log transaction
    await supabase.from('transactions').insert({ user_id: payment.user_id, type: 'credit', amount: payment.coins, note: `Coins purchased: ${payment.pack_type}` });

    res.json({ message: `${payment.coins} coins add kar diye!` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Reject payment
app.post('/api/admin/payments/:id/reject', adminMiddleware, async (req, res) => {
  await supabase.from('payment_requests').update({ status: 'rejected' }).eq('id', req.params.id);
  res.json({ message: 'Payment reject kar diya' });
});

// Manually add coins
app.post('/api/admin/coins/add', adminMiddleware, async (req, res) => {
  const { user_id, coins } = req.body;
  const { data: user } = await supabase.from('users').select('coins,name').eq('id', user_id).single();
  if (!user) return res.status(404).json({ error: 'User nahi mila' });
  await supabase.from('users').update({ coins: (user.coins || 0) + parseInt(coins) }).eq('id', user_id);
  await supabase.from('transactions').insert({ user_id, type: 'credit', amount: parseInt(coins), note: 'Admin manually added' });
  res.json({ message: `${coins} coins ${user.name} ko de diye!` });
});

// Stats
app.get('/api/admin/stats', adminMiddleware, async (req, res) => {
  const [total, pending, approved, payments] = await Promise.all([
    supabase.from('users').select('id', { count: 'exact' }).eq('is_admin', false),
    supabase.from('users').select('id', { count: 'exact' }).eq('status', 'pending'),
    supabase.from('users').select('id', { count: 'exact' }).eq('status', 'approved'),
    supabase.from('payment_requests').select('coins').eq('status', 'approved')
  ]);
  const totalCoins = (payments.data || []).reduce((sum, p) => sum + p.coins, 0);
  res.json({
    total_users: total.count,
    pending_users: pending.count,
    approved_users: approved.count,
    total_coins_sold: totalCoins
  });
});

// Health check
app.get('/', (req, res) => res.json({ status: 'DilConnect API Running ✅', version: '1.0.0' }));
app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

// UPI Info
app.get('/api/payment/info', (req, res) => {
  res.json({
    upi_id: process.env.UPI_ID,
    upi_name: process.env.UPI_NAME,
    whatsapp: process.env.WHATSAPP_NUMBER,
    plans: [
      { id: 'starter', name: 'Starter Pack', coins: 50, price: 99 },
      { id: 'standard', name: 'Standard Pack', coins: 150, price: 249 },
      { id: 'premium', name: 'Premium Pack', coins: 350, price: 499 }
    ]
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`DilConnect server running on port ${PORT}`));
