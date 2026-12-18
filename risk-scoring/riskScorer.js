const db=require('../database/db');
const {poll,sqlTime}=require('../workers/windows');
const {canonicalIP}=require('../security/api');
const WEIGHTS={BRUTE_FORCE:20,PORT_SCAN:20,LOGIN_SPIKE:25,PORT_SPIKE:25,ODD_HOUR:15};
const LOOKBACK_MINUTES=10,POLL_INTERVAL_MS=20000;
const THRESHOLDS={CRITICAL:90,HIGH:60,MEDIUM:30};
function getRiskLevel(score){return score>=THRESHOLDS.CRITICAL?'CRITICAL':score>=THRESHOLDS.HIGH?'HIGH':score>=THRESHOLDS.MEDIUM?'MEDIUM':'LOW';}
function scoreEvidence(rows){
    const windows=new Map();
    let latest=null;
    for(const r of rows){
        if(!Object.hasOwn(WEIGHTS,r.kind))continue;
        const window=String(r.window_start), family=r.kind==='ODD_HOUR'?'odd':['BRUTE_FORCE','LOGIN_SPIKE'].includes(r.kind)?'login':'network';
        const key=window+'|'+family;
        if(!windows.has(key)||WEIGHTS[r.kind]>WEIGHTS[windows.get(key)])windows.set(key,r.kind);
        const at=String(r.detected_at);if(!latest||at>latest)latest=at;
    }
    let score_brute=0,score_portscan=0,score_anomaly=0,score_odd_hour=0,login=0,network=0;
    for(const [key,kind] of [...windows].sort(([a],[b])=>a.localeCompare(b))){
        const family=key.split('|').at(-1);
        if(family==='odd'){score_odd_hour=15;continue;}
        const current=family==='login'?login:network;
        const points=Math.min(60-current,WEIGHTS[kind]);
        if(family==='login')login+=points;else network+=points;
        if(kind==='BRUTE_FORCE')score_brute+=points;else if(kind==='PORT_SCAN')score_portscan+=points;else score_anomaly+=points;
    }
    const total_score=score_brute+score_portscan+score_anomaly+score_odd_hour;
    return {score_brute,score_portscan,score_anomaly,score_odd_hour,total_score,risk_level:getRiskLevel(total_score),latest_evidence_at:latest};
}
async function evidence(conn,ip,now){
    const since=sqlTime(now-LOOKBACK_MINUTES*60000),until=sqlTime(now);
    const [rows]=await conn.execute(`SELECT rule_type AS kind,window_start,detected_at FROM incidents WHERE source_ip=? AND detected_at>? AND detected_at<=? UNION ALL SELECT anomaly_type AS kind,window_start,detected_at FROM anomalies WHERE source_ip=? AND detected_at>? AND detected_at<=?`,[ip,since,until,ip,since,until]);
    return rows;
}
async function computeScore(source_ip,conn=db,now=Date.now()){return {source_ip,...scoreEvidence(await evidence(conn,source_ip,now))};}
async function scoreAll({database=db,now=Date.now()}={}){
    return database.lockedTransaction('scorer',async conn=>{
        const since=sqlTime(now-LOOKBACK_MINUTES*60000),until=sqlTime(now);
        const [rows]=await conn.execute(`SELECT source_ip FROM incidents WHERE detected_at>? AND detected_at<=? UNION SELECT source_ip FROM anomalies WHERE detected_at>? AND detected_at<=? UNION SELECT source_ip FROM risk_scores WHERE total_score>0`,[since,until,since,until]);
        let scored=0;
        for(const row of rows){
            const ip=canonicalIP(row.source_ip);if(!ip)continue;
            const s=await computeScore(ip,conn,now);
            await conn.execute(`INSERT INTO risk_scores(source_ip,score_brute,score_portscan,score_anomaly,score_odd_hour,total_score,risk_level,last_calculated,latest_evidence_at) VALUES (?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE score_brute=VALUES(score_brute),score_portscan=VALUES(score_portscan),score_anomaly=VALUES(score_anomaly),score_odd_hour=VALUES(score_odd_hour),total_score=VALUES(total_score),risk_level=VALUES(risk_level),last_calculated=VALUES(last_calculated),latest_evidence_at=VALUES(latest_evidence_at)`,[ip,s.score_brute,s.score_portscan,s.score_anomaly,s.score_odd_hour,s.total_score,s.risk_level,until,s.latest_evidence_at]);
            scored++;
        }
        return {scored,busy:false};
    });
}
async function getScore(source_ip){const [rows]=await db.execute('SELECT * FROM risk_scores WHERE source_ip=? LIMIT 1',[source_ip]);return rows[0]||null;}
if(require.main===module)poll('scorer',scoreAll,POLL_INTERVAL_MS);
module.exports={scoreAll,getScore,computeScore,scoreEvidence,THRESHOLDS,WEIGHTS};
