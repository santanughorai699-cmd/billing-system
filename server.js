const express = require('express');
const { createClient } = require('@libsql/client');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 8000;

app.use(express.json({ limit: '5mb' }));
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const tursoUrl = (process.env.TURSO_DATABASE_URL || '').trim();
const tursoToken = (process.env.TURSO_AUTH_TOKEN || '').trim();

if (!tursoUrl || !tursoToken) {
  console.error('CRITICAL: TURSO_DATABASE_URL or TURSO_AUTH_TOKEN is missing!');
}

const db = createClient({
  url: tursoUrl || 'file:billing.db',
  authToken: tursoToken || undefined,
});

const dbRun = async (sql, params = []) => {
  const result = await db.execute({ sql, args: params });
  return { lastID: Number(result.lastInsertRowid || 0), changes: result.rowsAffected };
};

const dbGet = async (sql, params = []) => {
  const result = await db.execute({ sql, args: params });
  return result.rows[0] ? { ...result.rows[0] } : undefined;
};

const dbAll = async (sql, params = []) => {
  const result = await db.execute({ sql, args: params });
  return result.rows.map((r) => ({ ...r }));
};

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return password === stored;
  const [salt, key] = stored.split(':');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(hash, 'hex'));
}

const sessions = new Map();
const otpStore = new Map();

function createToken(user) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    user_id: user.user_id,
    role: user.role,
    name: user.name,
  });
  return token;
}

async function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const session = sessions.get(token);
  if (!session) return res.status(401).json({ detail: 'Session expired. Please sign in again.' });
  const dbUser = await dbGet('SELECT user_id, name, role, email FROM users WHERE user_id = ?', [session.user_id]);
  if (!dbUser) {
    sessions.delete(token);
    return res.status(401).json({ detail: 'User account not found.' });
  }
  req.user = dbUser;
  req.token = token;
  next();
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ detail: 'Admin access required.' });
  }
  next();
}

async function sendOtpEmail(toEmail, userName, otp) {
  const subject = `Kalyani Embroidery - Password Reset OTP: ${otp}`;
  const html = `
    <div style="font-family:sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e4d5bf;border-radius:12px;">
      <h2 style="color:#7a1f3d;margin-top:0;">Kalyani Embroidery</h2>
      <p>Hello <strong>${userName}</strong>,</p>
      <p>Your 6-digit OTP to reset your password is:</p>
      <div style="font-size:28px;font-weight:bold;letter-spacing:6px;background:#fdf8f0;padding:14px;text-align:center;border-radius:8px;color:#7a1f3d;border:1px dashed #c9a24a;">
        ${otp}
      </div>
      <p style="font-size:12px;color:#666;margin-top:16px;">This OTP is valid for 10 minutes. If you did not request this, ignore this email.</p>
    </div>
  `;

  if (process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
    const nodemailer = require('nodemailer');
    const transporter = nodemailer.createTransport({
      service: 'gmail',
      auth: {
        user: process.env.GMAIL_USER,
        pass: process.env.GMAIL_APP_PASSWORD,
      },
    });
    await transporter.sendMail({
      from: `"Kalyani Embroidery" <${process.env.GMAIL_USER}>`,
      to: toEmail,
      subject,
      html,
    });
    return;
  }

  if (process.env.RESEND_API_KEY) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: process.env.RESEND_FROM || 'Kalyani Embroidery <onboarding@resend.dev>',
        to: [toEmail],
        subject,
        html,
      }),
    });
    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Email send failed: ${errText}`);
    }
    return;
  }

  console.log(`[OTP FALLBACK] User: ${userName} | Email: ${toEmail} | OTP: ${otp}`);
}

async function logActivity({
  event_type,
  actor_id,
  actor_name,
  bill_id = null,
  bill_no = '',
  customer_name = '',
  previous_worker_name = '',
  target_worker_name = '',
}) {
  await dbRun(
    `INSERT INTO work_activity
     (event_type, actor_id, actor_name, bill_id, bill_no, customer_name, previous_worker_name, target_worker_name, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      event_type,
      actor_id,
      actor_name,
      bill_id,
      bill_no,
      customer_name,
      previous_worker_name,
      target_worker_name,
      new Date().toISOString(),
    ]
  );
}

async function initDb() {
  await dbRun(`
    CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'employee',
      email TEXT DEFAULT ''
    )
  `);

  const userCols = await dbAll(`PRAGMA table_info(users)`);
  if (!userCols.some((c) => c.name === 'email')) {
    await dbRun(`ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''`);
  }

  await dbRun(`
    CREATE TABLE IF NOT EXISTS bills (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      billNo TEXT NOT NULL,
      item TEXT DEFAULT '',
      delivery_date TEXT DEFAULT '',
      delivery_alert_accepted INTEGER DEFAULT 0,
      delivery_remind_on TEXT DEFAULT '',
      measurements TEXT DEFAULT '{}',
      amount REAL DEFAULT 0,
      down REAL DEFAULT 0,
      pending REAL DEFAULT 0,
      created_by TEXT DEFAULT '',
      created_by_name TEXT DEFAULT '',
      created_at TEXT NOT NULL,
      work_completed_by TEXT DEFAULT '',
      work_completed_by_name TEXT DEFAULT '',
      work_completed_at TEXT DEFAULT '',
      work_change_requested_by TEXT DEFAULT '',
      work_change_requested_by_name TEXT DEFAULT '',
      work_change_requested_to TEXT DEFAULT '',
      work_change_requested_to_name TEXT DEFAULT '',
      work_change_requested_at TEXT DEFAULT ''
    )
  `);

  const billCols = await dbAll(`PRAGMA table_info(bills)`);
  const missingBillCols = [
    ['delivery_alert_accepted', 'INTEGER DEFAULT 0'],
    ['delivery_remind_on', "TEXT DEFAULT ''"],
    ['created_by', "TEXT DEFAULT ''"],
    ['created_by_name', "TEXT DEFAULT ''"],
    ['work_completed_by', "TEXT DEFAULT ''"],
    ['work_completed_by_name', "TEXT DEFAULT ''"],
    ['work_completed_at', "TEXT DEFAULT ''"],
    ['work_change_requested_by', "TEXT DEFAULT ''"],
    ['work_change_requested_by_name', "TEXT DEFAULT ''"],
    ['work_change_requested_to', "TEXT DEFAULT ''"],
    ['work_change_requested_to_name', "TEXT DEFAULT ''"],
    ['work_change_requested_at', "TEXT DEFAULT ''"],
  ];
  for (const [colName, colDef] of missingBillCols) {
    if (!billCols.some((c) => c.name === colName)) {
      await dbRun(`ALTER TABLE bills ADD COLUMN ${colName} ${colDef}`);
    }
  }

  await dbRun(`
    CREATE TABLE IF NOT EXISTS work_activity (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      bill_id INTEGER,
      bill_no TEXT DEFAULT '',
      customer_name TEXT DEFAULT '',
      previous_worker_name TEXT DEFAULT '',
      target_worker_name TEXT DEFAULT '',
      created_at TEXT NOT NULL
    )
  `);

  const activityCols = await dbAll(`PRAGMA table_info(work_activity)`);
  const missingActivityCols = [
    ['event_type', "TEXT DEFAULT ''"],
    ['actor_id', "TEXT DEFAULT ''"],
    ['actor_name', "TEXT DEFAULT ''"],
    ['bill_id', 'INTEGER'],
    ['bill_no', "TEXT DEFAULT ''"],
    ['customer_name', "TEXT DEFAULT ''"],
    ['previous_worker_name', "TEXT DEFAULT ''"],
    ['target_worker_name', "TEXT DEFAULT ''"],
    ['created_at', "TEXT DEFAULT ''"],
  ];
  for (const [colName, colDef] of missingActivityCols) {
    if (!activityCols.some((c) => c.name === colName)) {
      await dbRun(`ALTER TABLE work_activity ADD COLUMN ${colName} ${colDef}`);
    }
  }

  const adminExists = await dbGet('SELECT user_id FROM users WHERE user_id = ?', ['samaresh']);
  if (!adminExists) {
    await dbRun(
      'INSERT INTO users (user_id, name, password, role, email) VALUES (?, ?, ?, ?, ?)',
      ['samaresh', 'Samaresh', hashPassword('s1'), 'admin', '']
    );
  }

  const empExists = await dbGet('SELECT user_id FROM users WHERE user_id = ?', ['bimal']);
  if (!empExists) {
    await dbRun(
      'INSERT INTO users (user_id, name, password, role, email) VALUES (?, ?, ?, ?, ?)',
      ['bimal', 'Bimal', hashPassword('b1'), 'employee', '']
    );
  }
}

app.post('/api/login', async (req, res) => {
  try {
    const userId = String(req.body.user_id || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = await dbGet('SELECT * FROM users WHERE LOWER(user_id) = ?', [userId]);
    if (!user || !verifyPassword(password, user.password)) {
      return res.status(401).json({ detail: 'Invalid User ID or Password' });
    }
    const token = createToken(user);
    res.json({ token, user_id: user.user_id, role: user.role, name: user.name });
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.post('/api/logout', (req, res) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  sessions.delete(token);
  res.json({ ok: true });
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json(req.user);
});

app.post('/api/forgot-password/send', async (req, res) => {
  try {
    const userId = String(req.body.user_id || '').trim().toLowerCase();
    const user = await dbGet('SELECT * FROM users WHERE LOWER(user_id) = ?', [userId]);
    if (!user) {
      return res.status(404).json({ detail: 'User ID not found' });
    }
    if (!user.email || !user.email.includes('@')) {
      return res.status(400).json({ detail: 'No email address registered for this User ID. Ask Admin to set your email first.' });
    }

    const otp = String(Math.floor(100000 + Math.random() * 900000));
    otpStore.set(user.user_id, { otp, expiresAt: Date.now() + 10 * 60 * 1000 });

    await sendOtpEmail(user.email, user.name, otp);
    const maskedEmail = user.email.replace(/(.{2})(.*)(@.*)/, '$1***$3');
    res.json({ message: `A 6-digit OTP has been sent to ${maskedEmail}.` });
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.post('/api/forgot-password/reset', async (req, res) => {
  try {
    const userId = String(req.body.user_id || '').trim().toLowerCase();
    const otp = String(req.body.otp || '').trim();
    const password = String(req.body.password || '');

    if (password.length < 2) {
      return res.status(400).json({ detail: 'Password must be at least 2 characters' });
    }

    const user = await dbGet('SELECT * FROM users WHERE LOWER(user_id) = ?', [userId]);
    if (!user) return res.status(404).json({ detail: 'User ID not found' });

    const record = otpStore.get(user.user_id);
    if (!record || record.expiresAt < Date.now() || record.otp !== otp) {
      return res.status(400).json({ detail: 'Invalid or expired OTP' });
    }

    await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [hashPassword(password), user.user_id]);
    otpStore.delete(user.user_id);
    res.json({ message: 'Password reset successfully! You can now sign in.' });
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.get('/api/users', authMiddleware, adminOnly, async (req, res) => {
  const users = await dbAll('SELECT user_id, name, role, email FROM users ORDER BY rowid ASC');
  res.json(users);
});

app.get('/api/workers', authMiddleware, async (req, res) => {
  const workers = await dbAll('SELECT user_id, name, role FROM users ORDER BY name ASC');
  res.json(workers);
});

app.post('/api/users', authMiddleware, adminOnly, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!name || password.length < 2) {
      return res.status(400).json({ detail: 'Valid name and 2+ char password required' });
    }

    let baseId = name.toLowerCase().replace(/[^a-z]/g, '').slice(0, 16) || 'staff';
    let candidateId = baseId;
    let suffix = 1;
    while (await dbGet('SELECT user_id FROM users WHERE user_id = ?', [candidateId])) {
      candidateId = `${baseId}${String.fromCharCode(96 + suffix)}`;
      suffix += 1;
    }

    await dbRun(
      'INSERT INTO users (user_id, name, password, role, email) VALUES (?, ?, ?, ?, ?)',
      [candidateId, name, hashPassword(password), 'employee', email]
    );

    await logActivity({
      event_type: 'user_created',
      actor_id: req.user.user_id,
      actor_name: req.user.name,
      customer_name: name,
      target_worker_name: candidateId,
    });

    res.json({ user_id: candidateId, name, role: 'employee', email });
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.put('/api/users/:id', authMiddleware, adminOnly, async (req, res) => {
  const role = req.body.role === 'admin' ? 'admin' : 'employee';
  await dbRun('UPDATE users SET role = ? WHERE user_id = ?', [role, req.params.id]);
  await logActivity({
    event_type: 'user_role_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: req.params.id,
    target_worker_name: role.toUpperCase(),
  });
  res.json({ ok: true });
});

app.put('/api/users/:id/password', authMiddleware, adminOnly, async (req, res) => {
  const password = String(req.body.password || '');
  if (password.length < 2) return res.status(400).json({ detail: 'Password must be at least 2 characters' });
  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [hashPassword(password), req.params.id]);
  await logActivity({
    event_type: 'user_password_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: req.params.id,
  });
  res.json({ ok: true });
});

app.put('/api/users/:id/email', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.user_id !== req.params.id) {
    return res.status(403).json({ detail: 'Not allowed' });
  }
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ detail: 'Invalid email address' });
  }
  await dbRun('UPDATE users SET email = ? WHERE user_id = ?', [email, req.params.id]);
  await logActivity({
    event_type: 'user_email_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: req.params.id,
    target_worker_name: email,
  });
  res.json({ ok: true, email });
});

app.delete('/api/users/:id', authMiddleware, adminOnly, async (req, res) => {
  if (req.params.id === req.user.user_id) {
    return res.status(400).json({ detail: "You can't delete yourself" });
  }
  await dbRun('DELETE FROM users WHERE user_id = ?', [req.params.id]);
  await logActivity({
    event_type: 'user_deleted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: req.params.id,
  });
  res.json({ ok: true });
});

function parseBillRow(row) {
  if (!row) return null;
  let measurements = {};
  try { measurements = JSON.parse(row.measurements || '{}'); } catch {}
  return { ...row, measurements };
}

app.get('/api/bills', authMiddleware, async (req, res) => {
  const rows = await dbAll('SELECT * FROM bills ORDER BY id DESC');
  res.json(rows.map(parseBillRow));
});

app.post('/api/bills', authMiddleware, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const rawPhone = String(req.body.phone || '').replace(/\D/g, '');
    const phone = rawPhone.length === 10 ? `91${rawPhone}` : rawPhone;
    const billNo = String(req.body.billNo || '').trim();
    const item = String(req.body.item || '').trim();
    const deliveryDate = String(req.body.deliveryDate || '').trim();
    const measurements = JSON.stringify(req.body.measurements || {});
    const amount = Number(req.body.amount) || 0;
    const down = Number(req.body.down) || 0;
    const pending = Math.max(0, amount - down);
    const createdAt = new Date().toISOString();

    const result = await dbRun(
      `INSERT INTO bills (name, phone, billNo, item, delivery_date, measurements, amount, down, pending, created_by, created_by_name, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [name, phone, billNo, item, deliveryDate, measurements, amount, down, pending, req.user.user_id, req.user.name, createdAt]
    );

    await logActivity({
      event_type: 'bill_created',
      actor_id: req.user.user_id,
      actor_name: req.user.name,
      bill_id: result.lastID,
      bill_no: billNo,
      customer_name: name,
      target_worker_name: `Bill #${billNo}`,
    });

    const created = await dbGet('SELECT * FROM bills WHERE id = ?', [result.lastID]);
    res.json(parseBillRow(created));
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.put('/api/bills/:id', authMiddleware, async (req, res) => {
  try {
    const existing = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
    if (!existing) return res.status(404).json({ detail: 'Bill not found' });

    const name = String(req.body.name || '').trim();
    const rawPhone = String(req.body.phone || '').replace(/\D/g, '');
    const phone = rawPhone.length === 10 ? `91${rawPhone}` : rawPhone;
    const billNo = String(req.body.billNo || '').trim();
    const item = String(req.body.item || '').trim();
    const deliveryDate = String(req.body.deliveryDate || '').trim();
    const measurements = JSON.stringify(req.body.measurements || {});
    const amount = Number(req.body.amount) || 0;
    const down = Number(req.body.down) || 0;
    const pending = Math.max(0, amount - down);

    await dbRun(
      `UPDATE bills SET name = ?, phone = ?, billNo = ?, item = ?, delivery_date = ?, measurements = ?, amount = ?, down = ?, pending = ? WHERE id = ?`,
      [name, phone, billNo, item, deliveryDate, measurements, amount, down, pending, req.params.id]
    );

    await logActivity({
      event_type: 'bill_updated',
      actor_id: req.user.user_id,
      actor_name: req.user.name,
      bill_id: existing.id,
      bill_no: billNo,
      customer_name: name,
      target_worker_name: `Bill #${billNo}`,
    });

    const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
    res.json(parseBillRow(updated));
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.delete('/api/bills/:id', authMiddleware, adminOnly, async (req, res) => {
  const existing = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('DELETE FROM bills WHERE id = ?', [req.params.id]);
  await logActivity({
    event_type: 'bill_deleted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: existing.id,
    bill_no: existing.billNo,
    customer_name: existing.name,
    target_worker_name: `Bill #${existing.billNo}`,
  });
  res.json({ ok: true });
});

app.post('/api/bills/:id/delivery-alert/accept', authMiddleware, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('UPDATE bills SET delivery_alert_accepted = 1 WHERE id = ?', [bill.id]);
  await logActivity({
    event_type: 'delivery_reminder_accepted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: `Bill #${bill.billNo}`,
  });
  res.json({ ok: true });
});

app.post('/api/bills/:id/delivery-alert/remind', authMiddleware, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  const remindOn = String(req.body.remindOn || '').trim();
  await dbRun('UPDATE bills SET delivery_remind_on = ? WHERE id = ?', [remindOn, bill.id]);
  await logActivity({
    event_type: 'delivery_reminder_rescheduled',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: remindOn,
  });
  res.json({ ok: true });
});

app.post('/api/bills/:id/work-complete', authMiddleware, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  const workerId = req.user.role === 'admin' && req.body.workerId ? req.body.workerId : req.user.user_id;
  const worker = await dbGet('SELECT user_id, name FROM users WHERE user_id = ?', [workerId]);
  if (!worker) return res.status(404).json({ detail: 'Employee not found' });

  const completedAt = new Date().toISOString();
  await dbRun(
    'UPDATE bills SET work_completed_by = ?, work_completed_by_name = ?, work_completed_at = ? WHERE id = ?',
    [worker.user_id, worker.name, completedAt, bill.id]
  );

  await logActivity({
    event_type: 'work_completed',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: worker.name,
  });

  res.json({
    work_completed_by: worker.user_id,
    work_completed_by_name: worker.name,
    work_completed_at: completedAt,
  });
});

app.put('/api/bills/:id/work-complete', authMiddleware, adminOnly, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  const worker = await dbGet('SELECT user_id, name FROM users WHERE user_id = ?', [req.body.workerId]);
  if (!worker) return res.status(404).json({ detail: 'Employee not found' });

  await dbRun(
    `UPDATE bills SET work_completed_by = ?, work_completed_by_name = ?,
     work_change_requested_by = '', work_change_requested_by_name = '',
     work_change_requested_to = '', work_change_requested_to_name = '', work_change_requested_at = ''
     WHERE id = ?`,
    [worker.user_id, worker.name, bill.id]
  );

  await logActivity({
    event_type: 'work_assigned',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: worker.name,
  });

  res.json({
    work_completed_by: worker.user_id,
    work_completed_by_name: worker.name,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
  });
});

app.post('/api/bills/:id/work-change-request', authMiddleware, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  const target = await dbGet('SELECT user_id, name FROM users WHERE user_id = ?', [req.body.workerId]);
  if (!target) return res.status(404).json({ detail: 'Employee not found' });

  const requestedAt = new Date().toISOString();
  await dbRun(
    `UPDATE bills SET work_change_requested_by = ?, work_change_requested_by_name = ?,
     work_change_requested_to = ?, work_change_requested_to_name = ?, work_change_requested_at = ?
     WHERE id = ?`,
    [req.user.user_id, req.user.name, target.user_id, target.name, requestedAt, bill.id]
  );

  await logActivity({
    event_type: 'work_change_requested',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: target.name,
  });

  res.json({
    work_change_requested_by: req.user.user_id,
    work_change_requested_by_name: req.user.name,
    work_change_requested_to: target.user_id,
    work_change_requested_to_name: target.name,
    work_change_requested_at: requestedAt,
  });
});

app.get('/api/work-change-requests', authMiddleware, async (req, res) => {
  const rows = await dbAll(
    `SELECT id AS bill_id, billNo, name AS customer_name,
     work_completed_by, work_completed_by_name AS current_worker_name,
     work_change_requested_by, work_change_requested_by_name AS requester_name,
     work_change_requested_to, work_change_requested_to_name AS target_name
     FROM bills WHERE work_change_requested_to != ''`
  );
  const visible = rows.filter(
    (r) =>
      r.work_change_requested_by !== req.user.user_id &&
      (req.user.role === 'admin' || r.work_completed_by === req.user.user_id)
  );
  res.json(visible);
});

app.post('/api/bills/:id/work-change-response', authMiddleware, async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill || !bill.work_change_requested_to) {
    return res.status(404).json({ detail: 'No pending change request' });
  }

  const accept = Boolean(req.body.accept);
  const newWorkerId = accept ? bill.work_change_requested_to : bill.work_completed_by;
  const newWorkerName = accept ? bill.work_change_requested_to_name : bill.work_completed_by_name;

  await dbRun(
    `UPDATE bills SET work_completed_by = ?, work_completed_by_name = ?,
     work_change_requested_by = '', work_change_requested_by_name = '',
     work_change_requested_to = '', work_change_requested_to_name = '', work_change_requested_at = ''
     WHERE id = ?`,
    [newWorkerId, newWorkerName, bill.id]
  );

  await logActivity({
    event_type: accept ? 'work_change_accepted' : 'work_change_rejected',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: bill.work_change_requested_to_name,
  });

  res.json({
    work_completed_by: newWorkerId,
    work_completed_by_name: newWorkerName,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
  });
});

app.get('/api/work-activity', authMiddleware, async (req, res) => {
  const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const rows = await dbAll(
    'SELECT * FROM work_activity WHERE created_at >= ? ORDER BY id DESC LIMIT 100',
    [cutoff]
  );
  res.json(rows);
});

app.get('/api/work-stats', authMiddleware, adminOnly, async (req, res) => {
  const rows = await dbAll(`
    SELECT
      substr(b.work_completed_at, 1, 10) AS work_date,
      b.work_completed_by AS worker_id,
      COALESCE(u.name, b.work_completed_by_name) AS worker_name,
      COALESCE(u.role, 'employee') AS worker_role,
      COUNT(*) AS job_count
    FROM bills b
    LEFT JOIN users u ON u.user_id = b.work_completed_by
    WHERE b.work_completed_by != '' AND b.work_completed_at != ''
    GROUP BY work_date, b.work_completed_by
    ORDER BY work_date DESC, job_count DESC
  `);
  res.json(rows);
});

app.get(/.*/, (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
});
