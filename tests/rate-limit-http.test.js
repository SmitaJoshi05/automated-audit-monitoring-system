'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {once}=require('node:events');
const {loadTokens}=require('../security/api');

test('agent ingestion routes share an enforced HTTP quota and reject before writing to DB',async t=>{
    const roleTokens=Object.fromEntries(['AGENT','ANALYST','ADMIN'].map(role=>['AIMMS_'+role+'_TOKEN',randomBytes(32).toString('hex')]));
    let writes=0;
    const dbPath=require.resolve('../database/db');
    require.cache[dbPath]={id:dbPath,filename:dbPath,loaded:true,exports:{
        async execute(){writes++;return [{affectedRows:1}];}
    }};
    const {createApp}=require('../backend/server');
    const server=createApp(loadTokens(roleTokens)).listen(0,'127.0.0.1');
    await once(server,'listening');
    t.after(()=>new Promise(resolve=>server.close(resolve)));
    const origin='http://127.0.0.1:'+server.address().port;
    const authEvent={event_type:'failed_login',source_ip:'192.0.2.10'};
    const networkEvent={events:[{source_ip:'192.0.2.10',dest_ip:'192.0.2.20',port:443,protocol:'TCP'}]};
    async function submit(route,body){
        const response=await fetch(origin+route,{method:'POST',headers:{
            Authorization:'Bearer '+roleTokens.AIMMS_AGENT_TOKEN,'Content-Type':'application/json'
        },body:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
        await response.arrayBuffer();
        return response;
    }
    for(let i=0;i<299;i++)assert.equal((await submit('/event',authEvent)).status,201);
    assert.equal((await submit('/api/network-event',networkEvent)).status,201);
    assert.equal(writes,300);
    for(const [route,body] of [['/event',authEvent],['/api/network-event',networkEvent]]){
        const denied=await submit(route,body);
        assert.equal(denied.status,429);
        assert.ok(Number(denied.headers.get('Retry-After'))>0);
    }
    assert.equal(writes,300);
});
