const express = require('express');
const router = express.Router();
const {queryLimit} = require('../security/api');
const db = require('../database/db');

router.get('/incidents', async (req, res) => {
    try {
        const limit = queryLimit(req.query.limit);
        if (limit === null) return res.status(400).json({error:'Invalid limit'});

        const [rows] = await db.query(`
            SELECT * FROM incidents
            ORDER BY detected_at DESC
            LIMIT ?
        `, [limit]);

        res.json(rows);
    } catch (err) {
        console.error("Incidents API error");
        res.status(500).json({ error: 'Internal error' });
    }
});

router.post('/incidents/run-rules', async (req,res)=>{
    const result=await require('../detection/rule_engine').runAllRules();
    return res.status(result.busy?409:200).json(result);
});
module.exports = router;