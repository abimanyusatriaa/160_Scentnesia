const mysql = require('mysql2');

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'scentnesia'
});

db.connect(err => {
    if (err) {
        console.log('❌ Gagal konek database:', err.message);
    } else {
        console.log('✅ Database connected!');
    }
});

module.exports = db;
