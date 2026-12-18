const {runWindows,poll}=require('../workers/windows');
const {canonicalIP}=require('../security/api');
const CONFIG={ANALYSIS_WINDOW_SECONDS:60,POLL_INTERVAL_MS:30000,MIN_OBSERVATIONS:3,LOGIN_SPIKE_MULTIPLIER:3,PORT_SPIKE_MULTIPLIER:3,GLOBAL_FALLBACK_LOGINS:2,GLOBAL_FALLBACK_PORTS:5,ALPHA:0.2};
const empty=()=>({avg_login_attempts:0,total_observations:0,avg_ports_per_min:0,net_observations:0,active_hours:'0'.repeat(24)});
function observe(profile,kind,value,hour){
    const login=kind==='login', avgKey=login?'avg_login_attempts':'avg_ports_per_min',countKey=login?'total_observations':'net_observations';
    const out={...profile},count=Number(profile[countKey]),avg=Number(profile[avgKey]);
    const fallback=login?CONFIG.GLOBAL_FALLBACK_LOGINS:CONFIG.GLOBAL_FALLBACK_PORTS;
    const baseline=count>=CONFIG.MIN_OBSERVATIONS?Math.max(avg,1):fallback;
    const spike=value>baseline*(login?CONFIG.LOGIN_SPIKE_MULTIPLIER:CONFIG.PORT_SPIKE_MULTIPLIER);
    // Known high-risk rule evidence is also barred from baseline learning.
    const ruleEvidence=login?value>=5:value>=10;
    const hours=String(profile.active_hours);
    const odd=login&&count>=CONFIG.MIN_OBSERVATIONS&&hours[hour]==='0';
    const anomalies=[];
    if(spike)anomalies.push({type:login?'LOGIN_SPIKE':'PORT_SPIKE',value,baseline,ratio:value/baseline});
    if(odd)anomalies.push({type:'ODD_HOUR',value:hour,baseline:-1,ratio:null});
    if(!spike&&!ruleEvidence){
        out[avgKey]=count===0?value:avg+CONFIG.ALPHA*(value-avg);
        out[countKey]=Math.min(count+1,4294967295);
        // Low-volume activity can establish a new hour after being observed; the anomaly is not used to train the numeric baseline if a spike/rule hit.
        if(login)out.active_hours=hours.slice(0,hour)+'1'+hours.slice(hour+1);
    }
    return {profile:out,anomalies};
}
async function processWindow(conn,start,end){
    const [logins]=await conn.execute("SELECT source_ip,COUNT(*) AS count FROM events WHERE event_type='failed_login' AND created_at>=? AND created_at<? GROUP BY source_ip",[start,end]);
    const [net]=await conn.execute("SELECT source_ip,COUNT(DISTINCT port) AS count FROM network_events WHERE timestamp>=? AND timestamp<? AND connection_attempt=1 GROUP BY source_ip",[start,end]);
    const grouped=new Map();
    for(const [kind,rows] of [['login',logins],['network',net]])for(const row of rows){
        const ip=canonicalIP(row.source_ip);if(!ip)continue;
        if(!grouped.has(ip))grouped.set(ip,{});
        grouped.get(ip)[kind]=Number(row.count);
    }
    const hour=Number(start.slice(11,13));
    for(const [ip,activity] of grouped){
        const [rows]=await conn.execute('SELECT * FROM user_profiles WHERE source_ip=? FOR UPDATE',[ip]);
        let profile=rows[0]||empty();
        for(const kind of ['login','network']){
            if(activity[kind]===undefined)continue;
            const result=observe(profile,kind,activity[kind],hour);profile=result.profile;
            for(const a of result.anomalies)await conn.execute('INSERT INTO anomalies(source_ip,anomaly_type,current_value,baseline_value,deviation_ratio,window_start,detected_at) VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE current_value=VALUES(current_value),baseline_value=VALUES(baseline_value),deviation_ratio=VALUES(deviation_ratio)',[ip,a.type,a.value,a.baseline,a.ratio,start,end]);
        }
        await conn.execute('INSERT INTO user_profiles(source_ip,avg_login_attempts,total_observations,avg_ports_per_min,net_observations,active_hours,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE avg_login_attempts=VALUES(avg_login_attempts),total_observations=VALUES(total_observations),avg_ports_per_min=VALUES(avg_ports_per_min),net_observations=VALUES(net_observations),active_hours=VALUES(active_hours),last_seen=VALUES(last_seen)',[ip,profile.avg_login_attempts,profile.total_observations,profile.avg_ports_per_min,profile.net_observations,profile.active_hours,start,end]);
    }
}
function profileAll(options){return runWindows('profiler',processWindow,options);}
if(require.main===module)poll('profiler',profileAll,CONFIG.POLL_INTERVAL_MS);
module.exports={profileAll,processWindow,observe,empty,CONFIG};
