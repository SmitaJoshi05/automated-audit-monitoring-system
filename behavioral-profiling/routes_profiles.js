const express = require('express');
const router = express.Router();
const {canonicalIP, queryLimit, enumValue} = require('../security/api');
const db = require('../database/db');
const { profileAll } = require('./behavioralProfiler');

router.get('/profiles', async (req, res) => {
    try {
        const [rows] = await db.query(`
            SELECT   source_ip,
                     avg_login_attempts,
                     total_observations,
                     avg_ports_per_min,
                     net_observations,
                     active_hours,
                     first_seen,
                     last_seen
            FROM     user_profiles
            ORDER BY last_seen DESC
            LIMIT    100
        `);
        return res.json(rows);
    } catch (err) {
        return res.status(500).json({ error: 'Internal error' });
    }
});

router.get('/profiles/:ip', async (req, res) => {
    const ip = canonicalIP(req.params.ip);
    if (!ip) return res.status(400).json({error:'Invalid IP address'});
    try {
        const [rows] = await db.execute(
            'SELECT * FROM user_profiles WHERE source_ip = ? LIMIT 1',
            [ip]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'IP not found' });
        return res.json(rows[0]);
    } catch (err) {
        return res.status(500).json({ error: 'Internal error' });
    }
});

router.get('/anomalies', async (req, res) => {
    const limit = queryLimit(req.query.limit);
    if (limit === null) return res.status(400).json({error:'Invalid limit'});
    const type = enumValue(req.query.type,['LOGIN_SPIKE','PORT_SPIKE','ODD_HOUR']);
    if (type === null) return res.status(400).json({error:'Invalid anomaly type'});

    let sql = 'SELECT * FROM anomalies';
    const args = [];

    if (type) {
        sql += ' WHERE anomaly_type = ?';
        args.push(type);
    }

    sql += ' ORDER BY detected_at DESC LIMIT ?';
    args.push(limit);

    try {
        const [rows] = await db.query(sql, args);
        return res.json(rows);
    } catch (err) {
        return res.status(500).json({ error: 'Internal error' });
    }
});

router.post('/profiler/run', async (req, res) => {
    try {
        const result=await profileAll();
        return res.status(result.busy?409:200).json(result);
    } catch (err) {
        return res.status(500).json({ error: 'Internal error' });
    }
});

module.exports = router;