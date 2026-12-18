const express = require('express');
const router = express.Router();
const db = require('../database/db');
const {canonicalIP,queryLimit,enumValue} = require('../security/api');
const {runMitigation,cancelPreview} = require('./mitigationEngine');
const {createPolicy} = require('./policy');

router.get('/mitigations',async(req,res)=>{
    const limit=queryLimit(req.query.limit), action=enumValue(req.query.action,['BLOCK','UNBLOCK','WHITELIST_SKIP']);
    if(limit===null||action===null) return res.status(400).json({error:'Invalid limit or action'});
    try{
        const [rows]=await db.query('SELECT * FROM mitigations'+(action?' WHERE action = ?':'')+' ORDER BY actioned_at DESC LIMIT ?',action?[action,limit]:[limit]);
        res.json(rows);
    }catch{res.status(500).json({error:'Database error'});}
});
router.get('/mitigations/active',async(req,res)=>{
    try{
        // Historical ledger view, not confirmation of actual firewall state.
        const [rows]=await db.query(`
            SELECT m.source_ip,m.trigger_score,m.trigger_level,m.ban_duration_s,m.unblock_at,m.actioned_at AS blocked_at,m.note
            FROM mitigations m
            WHERE m.action='BLOCK' AND (m.unblock_at IS NULL OR m.unblock_at > UTC_TIMESTAMP())
            AND NOT EXISTS (SELECT 1 FROM mitigations later WHERE later.source_ip=m.source_ip
              AND later.action IN ('BLOCK','UNBLOCK') AND (later.actioned_at>m.actioned_at OR (later.actioned_at=m.actioned_at AND later.id>m.id)))
            ORDER BY m.actioned_at DESC LIMIT 200
        `);
        res.set('X-AIMMS-Firewall-State','unverified-ledger').json(rows);
    }catch{res.status(500).json({error:'Database error'});}
});
router.get('/mitigations/previews',async(req,res)=>{
    const [rows]=await db.query('SELECT * FROM mitigation_previews ORDER BY updated_at DESC LIMIT 200');
    res.json({mode:'dry-run',previews:rows});
});
router.post('/mitigations/unblock/:ip',async(req,res)=>{
    const ip=canonicalIP(req.params.ip);
    if(!ip)return res.status(400).json({error:'Invalid IP address'});
    const result=await cancelPreview(ip);
    if(result.busy)return res.status(409).json({error:'Mitigation worker busy',mode:'dry-run'});
    if(!result.cancelled)return res.status(404).json({error:'No active simulated mitigation',mode:'dry-run'});
    return res.json({mode:'dry-run',cancelled:true,live_operations:false});
});
router.post('/mitigations/run',async(req,res)=>{
    const result=await runMitigation();
    return res.status(result.busy?409:200).json(result);
});
router.get('/mitigations/config',(req,res)=>{
    const policy=createPolicy();
    res.json({mode:'dry-run',block_threshold:policy.threshold,temp_ban_seconds:policy.duration,permanent_bans:false,live_operations:false});
});
module.exports=router;
