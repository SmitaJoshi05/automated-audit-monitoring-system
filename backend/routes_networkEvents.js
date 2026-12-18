const express = require('express');
const router = express.Router();
const db = require('../database/db');
const {networkEvents} = require('../security/api');
router.post('/network-event', async (req,res)=>{
    if (req.aimmsRole !== 'AGENT') return res.status(403).json({error:'Collector permission required'});
    const rows = networkEvents(req.body);
    if (!rows) return res.status(400).json({error:'Invalid network events batch'});
    try {
        // Only fixed placeholders are generated; all request values are bound scalars.
        const placeholders = rows.map(()=>'(?, ?, ?, ?, ?)').join(', ');
        await db.execute('INSERT INTO network_events (source_ip, dest_ip, port, protocol, timestamp) VALUES '+placeholders, rows.flat());
        res.status(201).json({stored:rows.length});
    } catch { res.status(500).json({error:'Database error'}); }
});
router.get('/network-events/recent', async (req,res)=>{
    try {
        const [rows] = await db.query('SELECT source_ip, dest_ip, port, protocol, timestamp FROM network_events ORDER BY timestamp DESC LIMIT 100');
        res.json(rows);
    } catch { res.status(500).json({error:'Database error'}); }
});
module.exports = router;
