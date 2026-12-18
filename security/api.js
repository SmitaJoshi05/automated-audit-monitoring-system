'use strict';
const { createHash, timingSafeEqual, randomUUID } = require('node:crypto');
const { isIP } = require('node:net');

const ROLES = ['AGENT', 'ANALYST', 'ADMIN'];
function loadTokens(env = process.env) {
    const tokens = Object.fromEntries(ROLES.map(role => [role, env['AIMMS_' + role + '_TOKEN']]));
    if (Object.values(tokens).some(t => typeof t !== 'string' || !/^[A-Za-z0-9_-]{32,256}$/.test(t) || /^(change|replace|example|placeholder)/i.test(t)) ||
        new Set(Object.values(tokens)).size !== ROLES.length) {
        throw new Error('Configure three distinct random AIMMS role tokens (at least 32 URL-safe characters).');
    }
    return Object.fromEntries(ROLES.map(role => [role, digest(tokens[role])]));
}
function digest(s) { return createHash('sha256').update(s).digest(); }
function roleFor(header, tokens) {
    const match = /^Bearer ([A-Za-z0-9_-]{32,256})$/.exec(header || '');
    if (!match) return null;
    const hash = digest(match[1]);
    return ROLES.find(role => timingSafeEqual(hash, tokens[role])) || null;
}
function requireRole(tokens, ...allowed) {
    return (req, res, next) => {
        const role = roleFor(req.get('authorization'), tokens);
        if (!role) return res.status(401).set('WWW-Authenticate', 'Bearer').json({error:'Authentication required'});
        if (!allowed.includes(role)) return res.status(403).json({error:'Insufficient permissions'});
        req.aimmsRole = role;
        next();
    };
}
function rateLimit({ maximum, windowMs = 60000, key = req => req.ip, maxKeys = 2048 }) {
    const entries = new Map();
    let nextCleanup = 0;
    return (req, res, next) => {
        const now = Date.now();
        if (now >= nextCleanup) {
            for (const [k, entry] of entries) if (entry.until <= now) entries.delete(k);
            nextCleanup = now + windowMs;
        }
        const id = key(req);
        let entry = entries.get(id);
        if (!entry || entry.until <= now) {
            if (!entry && entries.size >= maxKeys) return res.status(429).json({error:'Request limit reached'});
            entry = {count:0, until:now + windowMs};
            entries.set(id, entry);
        }
        if (++entry.count > maximum) return res.status(429).set('Retry-After', String(Math.ceil((entry.until-now)/1000))).json({error:'Request limit reached'});
        next();
    };
}
function canonicalIP(value) {
    if (typeof value !== 'string' || value.includes('%') || !isIP(value)) return null;
    if (isIP(value) === 4) return value;
    // WHATWG URL normalizes IPv6; collapse IPv4-mapped IPv6 into the same identity.
    const ip = new URL('http://[' + value + ']/').hostname.slice(1,-1);
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip);
    if (mapped) { const a = parseInt(mapped[1],16), b = parseInt(mapped[2],16); return [a>>8,a&255,b>>8,b&255].join('.'); }
    return ip;
}
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const bounded = (v,n) => typeof v === 'string' && v.length <= n && !/[\u0000-\u001f\u007f]/.test(v);
function eventID(value) {
    if(value===undefined)return randomUUID();
    return typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)?value.toLowerCase():null;
}
function authEvent(value) {
    if (!plain(value) || value.event_type !== 'failed_login') return null;
    const ip = canonicalIP(value.source_ip);
    if (!ip || (value.username != null && !bounded(value.username,128)) ||
        (value.message != null && !bounded(value.message,2048))) return null;
    const id=eventID(value.event_id),time=timestamp(value.timestamp);
    if(!id||!time)return null;
    return [value.event_type, ip, value.username ?? null, value.message ?? null,id,time];
}
function timestamp(value) {
    if (value === undefined) return new Date().toISOString().slice(0,19).replace('T',' ');
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}Z?$/.test(value)) return null;
    const iso = value.replace(' ','T').replace(/Z?$/,'Z');
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0,19) !== iso.slice(0,19) ||
        ms > Date.now()+60000 || ms < Date.now()-86400000) return null;
    return new Date(ms).toISOString().slice(0,19).replace('T',' ');
}
function networkEvents(value) {
    if (!plain(value) || !Array.isArray(value.events) || value.events.length < 1 || value.events.length > 200) return null;
    const rows = [];
    for (const item of value.events) {
        if (!plain(item)) return null;
        const src = canonicalIP(item.source_ip), dst = canonicalIP(item.dest_ip), time = timestamp(item.timestamp);
        if (!src || !dst || !time || !['TCP','UDP'].includes(item.protocol) ||
            !Number.isInteger(item.port) || item.port < 1 || item.port > 65535) return null;
        const id=eventID(item.event_id),length=item.packet_length??null;
        if(!id||(length!==null&&(!Number.isInteger(length)||length<1||length>65535)))return null;
        const attempt=item.connection_attempt??null;
        if(attempt!==null&&typeof attempt!=='boolean')return null;
        rows.push([src,dst,item.port,item.protocol,time,id,length,attempt===null?null:Number(attempt)]);
    }
    return rows;
}
function queryLimit(value, defaultValue=50) {
    if (value === undefined) return defaultValue;
    if (typeof value !== 'string' || !/^[1-9]\d{0,2}$/.test(value) || +value > 200) return null;
    return Number(value);
}
function enumValue(value, allowed) {
    if (value === undefined) return undefined;
    if (typeof value !== 'string') return null;
    const upper = value.toUpperCase();
    return allowed.includes(upper) ? upper : null;
}
module.exports = { loadTokens, roleFor, requireRole, rateLimit, canonicalIP, authEvent, networkEvents, queryLimit, enumValue };
