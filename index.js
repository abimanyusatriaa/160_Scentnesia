const express = require('express');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const db = require('./db/connection');

const app = express();
const port = 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

/* ===============================
   🔐 API KEY VALIDATOR (ADMIN)
================================ */
function verifyApiKey(req, res, next) {
  const apiKey = req.body.api_key;

  if (!apiKey) {
    return res.status(401).json({ success: false, message: "API Key wajib diisi" });
  }

  db.query(
    'SELECT id FROM users WHERE api_key=? AND role="admin"',
    [apiKey],
    (err, rows) => {
      if (err || rows.length === 0) {
        return res.status(403).json({ success: false, message: "API Key tidak valid" });
      }
      next();
    }
  );
}

/* ===============================
   🔐 LOGIN & REGISTER
================================ */
app.post('/api/register', async (req, res) => {
  const { first_name, last_name, email, password, role } = req.body;
  if (!first_name || !last_name || !email || !password || !role)
    return res.json({ success: false });

  const hashed = await bcrypt.hash(password, 10);
  db.query(
    'INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)',
    [`${first_name} ${last_name}`, email, hashed, role],
    err => {
      if (err) return res.json({ success: false });
      res.json({ success: true });
    }
  );
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;

  db.query('SELECT * FROM users WHERE email=?', [email], async (err, rows) => {
    if (err || rows.length === 0) return res.json({ success: false });

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.json({ success: false });

    res.json({
      success: true,
      user: {
        id: user.id,
        name: user.name,
        role: user.role,
        api_key: user.api_key
      }
    });
  });
});

/* ===============================
   🔑 GENERATE API KEY
================================ */
app.post('/api/generate-key', (req, res) => {
  const { userId } = req.body;

  const apiKey = `SCNT-${crypto.randomBytes(16).toString('hex').toUpperCase()}`;

  db.query(
    'UPDATE users SET api_key=? WHERE id=?',
    [apiKey, userId],
    err => {
      if (err) return res.json({ success: false });
      res.json({ success: true, apiKey });
    }
  );
});

/* ===============================
   � VERIFY USER API KEY
================================ */
app.post('/api/verify-user-key', (req, res) => {
  const { api_key } = req.body;

  if (!api_key) {
    return res.json({ success: false, message: "API Key wajib diisi" });
  }

  db.query(
    'SELECT id, name FROM users WHERE api_key=? AND role="user"',
    [api_key],
    (err, rows) => {
      if (err || rows.length === 0) {
        return res.json({ success: false, message: "API Key tidak valid" });
      }
      res.json({ success: true, user: rows[0] });
    }
  );
});

/* ===============================
   �📖 READ (NO API KEY)
================================ */
app.get('/api/brands', (req, res) => {
  db.query('SELECT * FROM brands', (err, rows) => {
    if (err) return res.json([]);
    res.json(rows);
  });
});

app.get('/api/brands/:id/parfums', (req, res) => {
  db.query(
    'SELECT * FROM parfums WHERE brand_id=?',
    [req.params.id],
    (err, rows) => {
      if (err) return res.json([]);
      res.json(rows);
    }
  );
});

app.get('/api/admin/users', (req, res) => {
  db.query('SELECT id,name,email,role FROM users', (err, rows) => {
    if (err) return res.json([]);
    res.json(rows);
  });
});

app.get('/api/admin/stats', (req, res) => {
  const stats = {};
  db.query('SELECT COUNT(*) totalUsers FROM users', (e, r1) => {
    stats.users = r1[0].totalUsers;
    db.query('SELECT COUNT(*) totalBrands FROM brands', (e, r2) => {
      stats.brands = r2[0].totalBrands;
      db.query('SELECT COUNT(*) totalParfums FROM parfums', (e, r3) => {
        stats.parfums = r3[0].totalParfums;
        res.json(stats);
      });
    });
  });
});

/* ===============================
   ✏️ WRITE (API KEY REQUIRED)
================================ */
app.post('/api/admin/brands', verifyApiKey, (req, res) => {
  db.query('INSERT INTO brands(name) VALUES(?)', [req.body.name], err => {
    if (err) return res.json({ success: false });
    res.json({ success: true });
  });
});

app.put('/api/admin/brands/:id', verifyApiKey, (req, res) => {
  db.query(
    'UPDATE brands SET name=? WHERE id=?',
    [req.body.name, req.params.id],
    err => {
      if (err) return res.json({ success: false });
      res.json({ success: true });
    }
  );
});

app.delete('/api/admin/brands/:id', verifyApiKey, (req, res) => {
  db.query('DELETE FROM brands WHERE id=?', [req.params.id], err => {
    if (err) return res.json({ success: false });
    res.json({ success: true });
  });
});

app.post('/api/admin/parfums', verifyApiKey, (req, res) => {
  const { name, aroma, price, description, brand_id } = req.body;
  db.query(
    'INSERT INTO parfums(name,aroma,price,description,brand_id) VALUES(?,?,?,?,?)',
    [name, aroma, price, description, brand_id],
    err => {
      if (err) return res.json({ success: false });
      res.json({ success: true });
    }
  );
});

app.put('/api/admin/parfums/:id', verifyApiKey, (req, res) => {
  const { name, aroma, price, description, brand_id } = req.body;
  db.query(
    'UPDATE parfums SET name=?, aroma=?, price=?, description=?, brand_id=? WHERE id=?',
    [name, aroma, price, description, brand_id, req.params.id],
    err => {
      if (err) return res.json({ success: false });
      res.json({ success: true });
    }
  );
});

app.delete('/api/admin/parfums/:id', verifyApiKey, (req, res) => {
  db.query('DELETE FROM parfums WHERE id=?', [req.params.id], err => {
    if (err) return res.json({ success: false });
    res.json({ success: true });
  });
});

app.delete('/api/admin/users/:id', verifyApiKey, (req, res) => {
  db.query('DELETE FROM users WHERE id=?', [req.params.id], err => {
    if (err) return res.json({ success: false });
    res.json({ success: true });
  });
});

/* ===============================
   🚀 START
================================ */
app.listen(port, () => {
  console.log(`Server running: http://localhost:${port}`);
});
