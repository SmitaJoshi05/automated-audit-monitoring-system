const express = require('express');
const db = require('../database/db');
const {loadTokens, requireRole, rateLimit, authEvent} = require('../security/api');
const networkRoutes = require('./routes_networkEvents');
const incidentRoutes = require('./routes_incidents');
const profileRoutes = require('../behavioral-profiling/routes_profiles');
const riskRoutes = require('../risk-scoring/routes_riskScores');
const mitigationRoutes = require('../mitigation/routes_mitigation');

function createApp(tokens = loadTokens()) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);
  app.use((req,res,next) => {
    res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
    next();
  });
  app.use(rateLimit({maximum:600}));
  const adminLimit = rateLimit({maximum:12,key:req=>req.aimmsRole});
  const agentLimit = rateLimit({maximum:300,key:req=>req.aimmsRole});
  const json = express.json({limit:'256kb',strict:true});
  app.get('/', (req,res)=>res.send('AIMMS Backend Running'));
  app.post('/event', requireRole(tokens,'AGENT'), agentLimit, json, async (req,res)=>{
    const values = authEvent(req.body);
    if (!values) return res.status(400).json({error:'Invalid authentication event'});
    try {
      await db.execute('INSERT INTO events (event_type, source_ip, username, message,event_id,created_at) VALUES (?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE event_id=event_id', values);
      res.status(201).json({message:'Event accepted'});
    } catch { res.status(500).json({error:'Database error'}); }
  });
  app.use('/api', (req,res,next)=>{
    if (req.method === 'POST' && req.path === '/network-event') return requireRole(tokens,'AGENT')(req,res,()=>agentLimit(req,res,next));
    if (req.method === 'GET') return requireRole(tokens,'ANALYST','ADMIN')(req,res,next);
    if (req.method === 'POST') return requireRole(tokens,'ADMIN')(req,res,()=>adminLimit(req,res,next));
    return res.status(405).json({error:'Method not allowed'});
  }, (req,res,next)=>{
    const filters = { '/incidents':['limit'], '/anomalies':['type','limit'], '/risk-scores':['level'], '/mitigations':['action','limit'] };
    const allowed = filters[req.path.toLowerCase().replace(/\/$/,'')] || [];
    if (Object.keys(req.query).some(key=>!allowed.includes(key))) return res.status(400).json({error:'Unsupported query parameter'});
    next();
  }, json);
  for (const router of [networkRoutes,incidentRoutes,profileRoutes,riskRoutes,mitigationRoutes]) app.use('/api',router);
  app.use((req,res)=>res.status(404).json({error:'Not found'}));
  app.use((err,req,res,next)=>{
    if(res.headersSent) return next(err);
    const status=err.type==='entity.too.large'?413:err.type==='entity.parse.failed'?400:500;
    res.status(status).json({error:status===413?'Request too large':status===400?'Invalid JSON':'Internal error'});
  });
  return app;
}

async function start() {
  const app = createApp();
  require('../mitigation/policy').createPolicy();
  const host = process.env.AIMMS_BIND_HOST || '127.0.0.1';
  if (!['127.0.0.1','::1'].includes(host)) throw new Error('API must bind to loopback; use a trusted TLS reverse proxy for remote collectors.');
  const port = Number(process.env.AIMMS_PORT || 3000);
  if (!Number.isInteger(port)||port<1||port>65535) throw new Error('Invalid AIMMS_PORT');
  await db.checkReady();
  app.listen(port,host,()=>console.log('AIMMS backend listening on loopback'));
}
if (require.main === module) start().catch(()=>{console.error('AIMMS startup failed: check environment, database and token configuration');process.exitCode=1;db.end().catch(()=>{});});
module.exports = {createApp};
