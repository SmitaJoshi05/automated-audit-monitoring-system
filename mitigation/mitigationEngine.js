const db=require('../database/db');
const {createPolicy}=require('./policy');
const {sqlTime,utcMs,poll}=require('../workers/windows');
const CONFIG={POLL_INTERVAL_MS:15000,MODE:'dry-run',COOLDOWN_MS:60000,FRESH_MS:300000,SCORE_FRESH_MS:60000};
function transitionPreview(previous,candidate,policy,now){
    const active=previous?.state==='ACTIVE';
    const evidence=candidate?.latest_evidence_at?utcMs(candidate.latest_evidence_at):NaN;
    const calculated=candidate?.last_calculated?utcMs(candidate.last_calculated):NaN;
    const eligible=Number.isFinite(evidence)&&evidence<=now&&now-evidence<=CONFIG.FRESH_MS&&
        Number.isFinite(calculated)&&calculated<=now&&now-calculated<=CONFIG.SCORE_FRESH_MS&&
        policy.evaluate(candidate.source_ip,candidate.total_score).action==='WOULD_BLOCK';
    if(active){
        if(utcMs(previous.expires_at)<=now)return {...previous,state:'EXPIRED',updated_at:sqlTime(now)};
        if(!eligible)return {...previous,state:'CANCELLED',updated_at:sqlTime(now)};
        return null; // Never extend an active preview.
    }
    if(!eligible)return null;
    if(previous&&(evidence<=utcMs(previous.evidence_at)||now-utcMs(previous.updated_at)<CONFIG.COOLDOWN_MS))return null;
    return {source_ip:candidate.source_ip,evidence_at:sqlTime(evidence),state:'ACTIVE',trigger_score:Number(candidate.total_score),
        started_at:sqlTime(now),expires_at:sqlTime(now+policy.duration*1000),updated_at:sqlTime(now)};
}
async function save(conn,row){
    await conn.execute(`INSERT INTO mitigation_previews(source_ip,evidence_at,state,trigger_score,started_at,expires_at,updated_at) VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE evidence_at=VALUES(evidence_at),state=VALUES(state),trigger_score=VALUES(trigger_score),started_at=VALUES(started_at),expires_at=VALUES(expires_at),updated_at=VALUES(updated_at)`,[row.source_ip,row.evidence_at,row.state,row.trigger_score,row.started_at,row.expires_at,row.updated_at]);
}
async function runMitigation({database=db,now=Date.now(),policy=createPolicy()}={}){
    const result=await database.lockedTransaction('mitigation',async conn=>{
        const [rows]=await conn.execute('SELECT source_ip,total_score,risk_level,last_calculated,latest_evidence_at FROM risk_scores WHERE total_score>=? AND latest_evidence_at>=? AND last_calculated>=? ORDER BY total_score DESC LIMIT 200',[policy.threshold,sqlTime(now-CONFIG.FRESH_MS),sqlTime(now-CONFIG.SCORE_FRESH_MS)]);
        // Load the score of every active preview separately so the candidate limit cannot cancel valid active previews.
        const [active]=await conn.execute('SELECT p.*,r.total_score,r.last_calculated,r.latest_evidence_at FROM mitigation_previews p LEFT JOIN risk_scores r ON p.source_ip=r.source_ip WHERE p.state=\'ACTIVE\'');
        const changes=[];
        const known=new Set();
        for(const p of active){
            known.add(p.source_ip);
            const next=transitionPreview(p,p,policy,now);
            if(next){await save(conn,next);changes.push({source_ip:next.source_ip,state:next.state});}
        }
        for(const candidate of rows){
            if(known.has(candidate.source_ip))continue;
            const [old]=await conn.execute('SELECT * FROM mitigation_previews WHERE source_ip=? FOR UPDATE',[candidate.source_ip]);
            const next=transitionPreview(old[0],candidate,policy,now);
            if(next){await save(conn,next);changes.push({source_ip:next.source_ip,state:next.state,action:'WOULD_BLOCK',expires_at:next.expires_at});}
        }
        return {mode:'dry-run',busy:false,decisions:changes};
    });
    return {...result,mode:'dry-run',decisions:result.decisions||[]};
}
async function cancelPreview(ip,{database=db,now=Date.now()}={}){
    return database.lockedTransaction('mitigation',async conn=>{
        const [result]=await conn.execute("UPDATE mitigation_previews SET state='CANCELLED',updated_at=? WHERE source_ip=? AND state='ACTIVE'",[sqlTime(now),ip]);
        return {cancelled:result.affectedRows>0};
    });
}
// Expiry and cancellation are reconciled by the same serialized cycle.
async function runUnblockExpired(options){return runMitigation(options);}
if(require.main===module)poll('mitigation',runMitigation,CONFIG.POLL_INTERVAL_MS);
module.exports={runMitigation,runUnblockExpired,cancelPreview,transitionPreview,CONFIG};
