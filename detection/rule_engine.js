const {runWindows,poll}=require('../workers/windows');
const {canonicalIP}=require('../security/api');
const BRUTE_FORCE_THRESHOLD=5, PORT_SCAN_THRESHOLD=10,POLL_INTERVAL_MS=30000;
async function processWindow(conn,start,end){
    const [logins]=await conn.execute(
        "SELECT source_ip, COUNT(*) AS count FROM events WHERE event_type='failed_login' AND created_at>=? AND created_at<? GROUP BY source_ip HAVING COUNT(*)>=?",[start,end,BRUTE_FORCE_THRESHOLD]);
    // A vertical scan targets multiple distinct ports on a single destination.
    const [scans]=await conn.execute(
        "SELECT source_ip, MAX(port_count) AS count FROM (SELECT source_ip,dest_ip,COUNT(DISTINCT port) AS port_count FROM network_events WHERE timestamp>=? AND timestamp<? AND connection_attempt=1 GROUP BY source_ip,dest_ip HAVING COUNT(DISTINCT port)>=?) AS scans GROUP BY source_ip",
        [start,end,PORT_SCAN_THRESHOLD]);
    for(const [rule,rows] of [['BRUTE_FORCE',logins],['PORT_SCAN',scans]]){
        for(const row of rows){
            const ip=canonicalIP(row.source_ip);
            if(!ip)continue;
            await conn.execute('INSERT INTO incidents(source_ip,rule_type,detail,window_start,detected_at) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE detail=VALUES(detail)',[ip,rule,rule==='BRUTE_FORCE'?'Failed attempts: '+row.count:'Distinct destination ports: '+row.count,start,end]);
        }
    }
}
function runAllRules(options){return runWindows('rules',processWindow,options);}
if(require.main===module)poll('rules',runAllRules,POLL_INTERVAL_MS);
module.exports={runAllRules,processWindow,BRUTE_FORCE_THRESHOLD,PORT_SCAN_THRESHOLD};
