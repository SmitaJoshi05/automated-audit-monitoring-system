const db = require('../database/db');
const {createPolicy} = require('./policy');
const CONFIG = {POLL_INTERVAL_MS:15000, MODE:'dry-run'};
let running = false;
// Deliberately no OS commands. Preview results never create real BLOCK/UNBLOCK records.
async function runMitigation() {
    if(running) return {mode:'dry-run',busy:true,decisions:[]};
    running=true;
    try {
        const policy=createPolicy();
        const [rows]=await db.execute(`
            SELECT source_ip,total_score,risk_level FROM risk_scores
            WHERE total_score >= ? AND last_calculated > NOW() - INTERVAL 5 MINUTE
            ORDER BY total_score DESC LIMIT 200
        `,[policy.threshold]);
        return {mode:'dry-run',decisions:rows.map(row=>policy.evaluate(row.source_ip,row.total_score))};
    } finally {running=false;}
}
async function runUnblockExpired() {
    // Historical rules are not proven to belong to AIMMS. Never delete them automatically.
    return {mode:'dry-run',executed:false};
}
if(require.main===module) {
    async function cycle(){
        try{const result=await runMitigation();console.log('[mitigation] preview candidates:',result.decisions.length);}
        catch{console.error('[mitigation] preview failed');}
        setTimeout(cycle,CONFIG.POLL_INTERVAL_MS);
    }
    cycle();
}
module.exports={runMitigation,runUnblockExpired,CONFIG};
