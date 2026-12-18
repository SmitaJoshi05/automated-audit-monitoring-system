const test=require('node:test');
const assert=require('node:assert/strict');
const {sqlTime,closedEnd,runWindows}=require('../workers/windows');
const {processWindow:rules}=require('../detection/rule_engine');
const {observe,empty,processWindow:profile}=require('../behavioral-profiling/behavioralProfiler');
const {scoreEvidence,scoreAll}=require('../risk-scoring/riskScorer');
const {transitionPreview,cancelPreview}=require('../mitigation/mitigationEngine');
const {createPolicy}=require('../mitigation/policy');
const {deliver}=require('../agent/log_monitor');
const {networkEvents,authEvent}=require('../security/api');
const {randomUUID}=require('node:crypto');
const T=Date.UTC(2026,0,1,12,3,45);
const ip='192.0.2.15';
test('settled windows are non-overlapping UTC intervals and replay is skipped',async()=>{
    let checkpoint,processed=[];
    const database={async lockedTransaction(_,fn){return fn({async execute(sql,args){if(sql.startsWith('SELECT'))return [checkpoint?[{next_window:checkpoint}]:[]];checkpoint=args[1];return [{}];}});}};
    const handler=async(_,start,end)=>processed.push([start,end]);
    assert.equal(closedEnd(T),Date.UTC(2026,0,1,12,3));
    assert.deepEqual(await runWindows('rules',handler,{database,now:()=>T}),{processed:1,busy:false});
    assert.deepEqual(await runWindows('rules',handler,{database,now:()=>T}),{processed:0,busy:false});
    assert.deepEqual(await runWindows('rules',handler,{database,now:()=>T+120000}),{processed:2,busy:false});
    assert.equal(processed[0][1],processed[1][0]);assert.equal(processed[1][1],processed[2][0]);
});
test('failed window does not advance checkpoint; busy worker returns explicitly',async()=>{
    let writes=0;
    const database={async lockedTransaction(_,fn){return fn({async execute(sql){if(sql.startsWith('SELECT'))return [[]];writes++;}});}};
    await assert.rejects(runWindows('rules',async()=>{throw Error('fixture failure');},{database,now:()=>T}));
    assert.equal(writes,0);
    assert.deepEqual(await runWindows('rules',async()=>{assert.fail();},{database:{lockedTransaction:async()=>({busy:true})},now:()=>T}),{processed:0,busy:true});
});
test('rule engine stores brute force and vertical port scan using stable per-window keys',async()=>{
    const calls=[];
    const conn={async execute(sql,args){calls.push({sql,args});if(sql.includes('FROM events'))return [[{source_ip:ip,count:5}]];if(sql.includes('FROM network_events'))return [[{source_ip:ip,count:10}]];return [[]];}};
    await rules(conn,sqlTime(T-60000),sqlTime(T));
    assert.match(calls[1].sql,/GROUP BY source_ip,dest_ip/);
    assert.match(calls[1].sql,/COUNT\(DISTINCT port\)/);
    assert.match(calls[1].sql,/connection_attempt=1/);
    assert.equal(calls[0].args[2],5);assert.equal(calls[1].args[2],10);
    assert.deepEqual(calls.slice(2).map(c=>c.args[1]),['BRUTE_FORCE','PORT_SCAN']);
    assert.ok(calls.slice(2).every(c=>c.sql.includes('ON DUPLICATE KEY')));
});
test('profiling cold-start spike alerts without learning the suspicious observation',()=>{
    const initial=empty();
    const result=observe(initial,'login',20,12);
    assert.equal(result.anomalies[0].type,'LOGIN_SPIKE');
    assert.equal(result.profile.total_observations,0);
    const network=observe(initial,'network',30,12);
    assert.equal(network.anomalies[0].type,'PORT_SPIKE');
    assert.equal(network.profile.net_observations,0);
});
test('mature profile learns low-volume observations and signals unfamiliar hours',()=>{
    let p=empty();
    for(let i=0;i<3;i++)p=observe(p,'login',2,7).profile;
    assert.equal(p.total_observations,3);
    const result=observe(p,'login',2,8);
    assert.equal(result.anomalies[0].type,'ODD_HOUR');
    assert.equal(result.profile.active_hours[8],'1');
    const spike=observe(p,'login',15,9);
    assert.equal(spike.profile.avg_login_attempts,2);
    assert.equal(spike.profile.total_observations,3);
});
test('profile cycle merges authentication and network observations for one IP',async()=>{
    const calls=[];
    const conn={async execute(sql,args){calls.push({sql,args});if(sql.includes('FROM events'))return [[{source_ip:ip,count:2}]];if(sql.includes('FROM network_events'))return [[{source_ip:ip,count:3}]];return [[]];}};
    await profile(conn,'2026-01-01 12:02:00','2026-01-01 12:03:00');
    const upsert=calls.find(c=>c.sql.startsWith('INSERT INTO user_profiles'));
    assert.deepEqual(upsert.args.slice(0,5),[ip,2,1,3,1]);
    assert.equal(calls.filter(c=>c.sql.startsWith('INSERT INTO user_profiles')).length,1);
});
const evidence=(kind,minute=0)=>({kind,window_start:sqlTime(T+minute*60000),detected_at:sqlTime(T+(minute+1)*60000)});
test('correlated evidence and duplicate rows contribute only once per family/window',()=>{
    const result=scoreEvidence([evidence('BRUTE_FORCE'),evidence('BRUTE_FORCE'),evidence('LOGIN_SPIKE'),evidence('PORT_SCAN'),evidence('ODD_HOUR')]);
    assert.equal(result.total_score,60);assert.equal(result.score_brute,0);assert.equal(result.score_anomaly,25);assert.equal(result.risk_level,'HIGH');
});
test('risk scoring caps family contributions and returns low for no evidence',()=>{
    const many=Array.from({length:10},(_,i)=>[evidence('BRUTE_FORCE',i),evidence('PORT_SPIKE',i),evidence('ODD_HOUR',i)]).flat();
    const result=scoreEvidence(many);
    assert.equal(result.total_score,135);assert.equal(result.risk_level,'CRITICAL');
    assert.equal(scoreEvidence([]).total_score,0);assert.equal(scoreEvidence([]).latest_evidence_at,null);
});
test('scorer recalculates inactive previously scored IPs to zero',async()=>{
    const calls=[];
    const conn={async execute(sql,args){calls.push({sql,args});if(sql.includes('UNION SELECT'))return [[{source_ip:ip}]];if(sql.includes('UNION ALL'))return [[]];return [{}];}};
    const result=await scoreAll({database:{lockedTransaction:async(_,fn)=>fn(conn)},now:T});
    assert.equal(result.scored,1);
    assert.deepEqual(calls.at(-1).args.slice(0,7),[ip,0,0,0,0,0,'LOW']);
    assert.equal(calls.at(-1).args.at(-1),null);
});
test('preview lifecycle expires, refuses repeat evidence and observes cooldown',()=>{
    const policy=createPolicy({},{}),candidate={source_ip:ip,total_score:100,latest_evidence_at:sqlTime(T-1000),last_calculated:sqlTime(T)};
    const active=transitionPreview(null,candidate,policy,T);
    assert.equal(active.state,'ACTIVE');
    assert.equal(transitionPreview(active,candidate,policy,T+1000),null);
    const expired=transitionPreview(active,candidate,policy,T+300000);
    assert.equal(expired.state,'EXPIRED');
    assert.equal(transitionPreview(expired,{...candidate,last_calculated:sqlTime(T+301000)},policy,T+301000),null);
    const newEvidence={...candidate,latest_evidence_at:sqlTime(T+301000),last_calculated:sqlTime(T+301000)};
    assert.equal(transitionPreview(expired,newEvidence,policy,T+301000),null);
    assert.equal(transitionPreview(expired,{...newEvidence,last_calculated:sqlTime(T+361000)},policy,T+361000).state,'ACTIVE');
});
test('preview rejects stale or protected candidates, cancels when risk falls',()=>{
    const policy=createPolicy({},{}),candidate={source_ip:ip,total_score:100,latest_evidence_at:sqlTime(T),last_calculated:sqlTime(T)};
    assert.equal(transitionPreview(null,{...candidate,source_ip:'127.0.0.1'},policy,T),null);
    assert.equal(transitionPreview(null,{...candidate,latest_evidence_at:sqlTime(T-301000)},policy,T),null);
    const active=transitionPreview(null,candidate,policy,T);
    assert.equal(transitionPreview(active,{...candidate,total_score:0},policy,T+1000).state,'CANCELLED');
});
test('manual cancellation only updates active simulated records',async()=>{
    let query;
    const result=await cancelPreview(ip,{database:{lockedTransaction:async(_,fn)=>fn({execute:async(sql,args)=>{query=sql;return [{affectedRows:1}];}})},now:T});
    assert.equal(result.cancelled,true);assert.match(query,/UPDATE mitigation_previews/);assert.match(query,/state='ACTIVE'/);
});
test('collector retries identical event identity and respects permanent rejection',async()=>{
    const payloads=[];
    assert.equal(await deliver({source_ip:ip},async p=>{payloads.push(p);return {status:payloads.length===1?503:201};},{pause:async()=>{}}),true);
    assert.deepEqual(payloads[0],payloads[1]);
    let calls=0;
    assert.equal(await deliver({},async()=>{calls++;return {status:400};},{pause:async()=>{}}),false);
    assert.equal(calls,1);
});
test('ingestion preserves IDs and validates packet length',()=>{
    const id=randomUUID(),event={source_ip:ip,dest_ip:'192.0.2.20',port:80,protocol:'TCP',event_id:id,packet_length:500,connection_attempt:true};
    assert.equal(networkEvents({events:[event]})[0][5],id);
    assert.equal(networkEvents({events:[event]})[0][6],500);
    assert.equal(networkEvents({events:[event]})[0][7],1);
    assert.equal(networkEvents({events:[{...event,connection_attempt:'true'}]}),null);
    assert.equal(networkEvents({events:[{...event,packet_length:-1}]}),null);
    assert.equal(authEvent({source_ip:ip,event_type:'failed_login',event_id:'bad'}),null);
});
