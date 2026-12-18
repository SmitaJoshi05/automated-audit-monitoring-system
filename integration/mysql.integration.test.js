'use strict';
// Explicitly opt in to a NEW disposable loopback database; never run against real data.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {randomBytes,randomUUID}=require('node:crypto');
const {once}=require('node:events');
const {execFileSync}=require('node:child_process');
const mysql=require('mysql2/promise');
const {dbSettings}=require('../config/environment');
const {initializeEmptyDatabase}=require('../scripts/init-db');
const {sqlTime,closedEnd}=require('../workers/windows');

test('disposable MySQL: authenticated ingestion, aggregation, detection, scoring, preview and recovery',{timeout:120000},async t=>{
    if(process.env.AIMMS_MYSQL_TEST!=='1'||process.env.DB_HOST!=='127.0.0.1'||process.env.DB_NAME!=='aimms_test'||process.env.AIMMS_MITIGATION_MODE!=='dry-run'||process.env.AIMMS_CONFIRM_EMPTY_DATABASE!=='aimms_test')
        throw Error('Requires explicit opt-in to a fresh, disposable loopback aimms_test database in dry-run mode');
    if(process.env.AIMMS_ENV_FILE||fs.existsSync(path.resolve(__dirname,'../.env')))throw Error('Do not use a project environment file for integration tests');
    t.mock.method(require('node:os'),'networkInterfaces',()=>({}));
    const db=require('../database/db');
    const {createApp}=require('../backend/server');
    const {loadTokens}=require('../security/api');
    const {runAllRules}=require('../detection/rule_engine');
    const {profileAll}=require('../behavioral-profiling/behavioralProfiler');
    const {scoreAll}=require('../risk-scoring/riskScorer');
    const {runMitigation}=require('../mitigation/mitigationEngine');
    const {createPolicy}=require('../mitigation/policy');
    t.after(()=>db.end());
    const init=await mysql.createConnection({...dbSettings(process.env,{admin:true}),multipleStatements:true});
    try{
        const schema=fs.readFileSync(path.resolve(__dirname,'../database/schema.sql'),'utf8');
        await initializeEmptyDatabase(init,'aimms_test',schema);
        await assert.rejects(initializeEmptyDatabase(init,'aimms_test',schema),/non-empty/);
    }finally{await init.end();}
    await db.checkReady();
    const roleTokens=Object.fromEntries(['AGENT','ANALYST','ADMIN'].map(role=>['AIMMS_'+role+'_TOKEN',randomBytes(32).toString('hex')]));
    const server=createApp(loadTokens(roleTokens)).listen(0,'127.0.0.1');
    await once(server,'listening');
    t.after(()=>new Promise(resolve=>server.close(resolve)));
    const origin='http://127.0.0.1:'+server.address().port;
    async function call(route,role,method='GET',body,expected=200){
        const response=await fetch(origin+route,{method,headers:{...(role?{Authorization:'Bearer '+roleTokens['AIMMS_'+role+'_TOKEN']}:{}),...(body!==undefined?{'Content-Type':'application/json'}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(5000)});
        assert.equal(response.status,expected,method+' '+route);return response.json();
    }
    const query=async(sql,args=[])=> (await db.execute(sql,args))[0];
    const end=closedEnd(Date.now()),target='192.0.2.50',normal='192.0.2.60',dest='192.0.2.80';
    const policy=createPolicy({AIMMS_MITIGATION_MODE:'dry-run'},{});
    await call('/api/incidents',null,'GET',undefined,401);
    await call('/api/mitigations/run','ANALYST','POST',undefined,403);
    const windows=[end-120000,end-60000];
    for(const start of windows){
        const timestamp=sqlTime(start+1000);
        const auth=Array.from({length:7},()=>({event_type:'failed_login',source_ip:target,event_id:randomUUID(),timestamp}));
        for(const event of auth)await call('/event','AGENT','POST',event,201);
        await call('/event','AGENT','POST',auth[0],201);
        for(let i=0;i<4;i++)await call('/event','AGENT','POST',{event_type:'failed_login',source_ip:normal,event_id:randomUUID(),timestamp},201);
        const packets=Array.from({length:16},(_,i)=>({source_ip:target,dest_ip:dest,port:1000+i,protocol:'TCP',timestamp,event_id:randomUUID(),packet_length:40,connection_attempt:true}));
        const responses=Array.from({length:16},(_,i)=>({...packets[i],source_ip:normal,event_id:randomUUID(),connection_attempt:false}));
        const batch={events:[...packets,...responses]};
        await call('/api/network-event','AGENT','POST',batch,201);
        await call('/api/network-event','AGENT','POST',batch,201);
        await call('/api/network-event','AGENT','POST',{events:[packets[0],{...packets[1],port:0}]},400);
        const clock=start+90000;
        assert.equal((await runAllRules({now:()=>clock})).processed,1);
        assert.equal((await profileAll({now:()=>clock})).processed,1);
        assert.equal((await runAllRules({now:()=>clock})).processed,0);
        assert.equal((await profileAll({now:()=>clock})).processed,0);
        const python=process.env.AIMMS_TEST_PYTHON||'python3';
        const count=execFileSync(python,['-c','from aggregation.aggregator import connect,aggregate_cycle; from datetime import datetime; import sys; db=connect(); print(aggregate_cycle(db,datetime.fromisoformat(sys.argv[1]))); db.close()',new Date(clock).toISOString()],{cwd:path.resolve(__dirname,'..'),encoding:'utf8',timeout:15000}).trim();
        assert.equal(count,'1');
        assert.equal(Number((await query('SELECT COUNT(*) AS n FROM events WHERE source_ip=? AND created_at>=? AND created_at<?',[target,sqlTime(start),sqlTime(start+60000)]))[0].n),7);
    }
    const incidents=await call('/api/incidents','ANALYST');
    assert.equal(incidents.length,4);assert.ok(incidents.every(x=>x.source_ip===target));
    assert.deepEqual(incidents.map(x=>x.rule_type).sort(),['BRUTE_FORCE','BRUTE_FORCE','PORT_SCAN','PORT_SCAN']);
    const anomalies=await call('/api/anomalies','ANALYST');
    assert.equal(anomalies.length,4);assert.ok(anomalies.every(x=>x.source_ip===target));
    const summaries=await call('/api/traffic-summary','ANALYST');
    assert.equal(summaries.length,4);
    for(const row of summaries){assert.equal(Number(row.packet_count),16);assert.equal(Number(row.total_bytes),640);assert.equal(Number(row.known_byte_packets),16);assert.equal(Number(row.unique_ports),16);}
    const scoreNow=end+30000;
    await scoreAll({now:scoreNow});
    const scores=await call('/api/risk-scores','ANALYST');
    assert.equal(scores.length,1);assert.equal(scores[0].source_ip,target);assert.equal(scores[0].total_score,100);assert.equal(scores[0].risk_level,'CRITICAL');
    const preview=await runMitigation({now:scoreNow,policy});
    assert.equal(preview.decisions[0].action,'WOULD_BLOCK');
    assert.equal((await runMitigation({now:scoreNow+1000,policy})).decisions.length,0);
    assert.equal((await call('/api/mitigations/previews','ANALYST')).previews[0].state,'ACTIVE');
    assert.equal((await runMitigation({now:scoreNow+300000,policy})).decisions[0].state,'EXPIRED');
    assert.deepEqual(await call('/api/mitigations','ANALYST'),[]);
    const ledger=await call('/api/mitigations/active','ANALYST');
    assert.deepEqual(ledger,[]);
    await scoreAll({now:scoreNow+11*60000});
    assert.equal((await call('/api/risk-scores','ANALYST'))[0].total_score,0);
    await assert.rejects(db.lockedTransaction('test_rollback',async conn=>{
        await conn.execute('INSERT INTO worker_checkpoints(worker_name,next_window) VALUES (?,?)',['test_rollback',sqlTime(end)]);
        throw Error('fixture rollback');
    }),/fixture rollback/);
    assert.equal((await query('SELECT * FROM worker_checkpoints WHERE worker_name=?',['test_rollback'])).length,0);
    assert.equal(await db.lockedTransaction('test_rollback',async()=> 'lock available'),'lock available');
});
