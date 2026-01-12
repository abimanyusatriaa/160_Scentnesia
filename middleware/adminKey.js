const db = require('../db/connection');

module.exports = (req, res, next) => {
    const key = req.header('X-API-KEY');

    if (!key) return res.status(403).json({ error: 'API Key required' });

    db.query('SELECT * FROM users WHERE api_key=? AND role="admin"', [key], (err, result) => {
        if (result.length === 0) return res.status(403).json({ error: 'Invalid API Key' });
        next();
    });
};
