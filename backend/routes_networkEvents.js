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
        const placeholders = rows.map(()=>'(?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
        await db.execute('INSERT INTO network_events (source_ip, dest_ip, port, protocol, timestamp,event_id,packet_length,connection_attempt) VALUES '+placeholders+' ON DUPLICATE KEY UPDATE event_id=event_id', rows.flat());
        res.status(201).json({accepted:rows.length});
    } catch { res.status(500).json({error:'Database error'}); }
});
router.get('/network-events/recent', async (req,res)=>{
    try {
        const [rows] = await db.query('SELECT source_ip, dest_ip, port, protocol, timestamp,packet_length,connection_attempt FROM network_events ORDER BY timestamp DESC LIMIT 100');
        res.json(rows);
    } catch { res.status(500).json({error:'Database error'}); }
});
router.get('/traffic-summary',async(req,res)=>{
    const [rows]=await db.query('SELECT src_ip,window_start,packet_count,total_bytes,known_byte_packets,unique_ports FROM traffic_summary ORDER BY window_start DESC LIMIT 200');
    res.json(rows);
});
module.exports = router;
