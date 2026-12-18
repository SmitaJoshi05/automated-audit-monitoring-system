const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {once}=require('node:events');
const api=require('../security/api');
const {createPolicy}=require('../mitigation/policy');
const {collectorConfig}=require('../security/collector');
const {parseFailedLogin}=require('../agent/log_monitor');
const roleTokens=Object.fromEntries(['AGENT','ANALYST','ADMIN'].map(role=>['AIMMS_'+role+'_TOKEN',randomBytes(32).toString('hex')]));
const tokens=api.loadTokens(roleTokens);

test('role tokens are required, distinct and not placeholders',()=>{
  assert.throws(()=>api.loadTokens({}));assert.throws(()=>api.loadTokens({...roleTokens,AIMMS_ADMIN_TOKEN:roleTokens.AIMMS_AGENT_TOKEN}));
  assert.throws(()=>api.loadTokens({...roleTokens,AIMMS_ADMIN_TOKEN:'replace_with_random_admin_token_123'}));
  assert.equal(api.roleFor('Bearer '+roleTokens.AIMMS_AGENT_TOKEN,tokens),'AGENT');
  assert.equal(api.roleFor('Bearer '+randomBytes(32).toString('hex'),tokens),null);
});
test('rate limiting bounds request count and returns Retry-After',()=>{
  const limiter=api.rateLimit({maximum:2,key:()=> 'fixture'});
  let next=0, status, headers={};
  const res={status(v){status=v;return this;},set(k,v){headers[k]=v;return this;},json(){return this;}};
  limiter({},res,()=>next++);limiter({},res,()=>next++);limiter({},res,()=>next++);
  assert.equal(next,2);assert.equal(status,429);assert.ok(Number(headers['Retry-After'])>0);
});
test('IP validation rejects option-like and malformed input and normalizes IPv6',()=>{
  for(const v of ['-a','192.0.2.1/24','192.0.2.1;invalid',' 192.0.2.1','999.1.1.1',{},null,'fe80::1%eth0'])assert.equal(api.canonicalIP(v),null);
  assert.equal(api.canonicalIP('::ffff:192.0.2.1'),'192.0.2.1');
  assert.equal(api.canonicalIP('2001:0db8:0:0:0:0:0:1'),'2001:db8::1');
});
test('authentication event binds only validated scalars',()=>{
  assert.deepEqual(api.authEvent({event_type:'failed_login',source_ip:'192.0.2.1',username:'sample'}).slice(0,4),['failed_login','192.0.2.1','sample',null]);
  for(const v of [{event_type:'unknown',source_ip:'192.0.2.1'},{event_type:'failed_login',source_ip:{}},{event_type:'failed_login',source_ip:'192.0.2.1',message:'x'.repeat(2049)}])assert.equal(api.authEvent(v),null);
});
test('network batch validates every entry, ports, types and time',()=>{
  const event={source_ip:'192.0.2.1',dest_ip:'192.0.2.2',port:22,protocol:'TCP'};
  assert.equal(api.networkEvents({events:[event]}).length,1);
  for(const events of [[],[event,null],Array(201).fill(event),[{...event,port:'22'}],[{...event,timestamp:'2026-02-30 12:00:00'}],[{...event,protocol:'anything'}]])assert.equal(api.networkEvents({events}),null);
});
test('limits and enum filters reject malformed types',()=>{
  for(const limit of ['-1','0','201','1x',[],{},'1.5'])assert.equal(api.queryLimit(limit),null);
  assert.equal(api.queryLimit('200'),200);
  assert.equal(api.enumValue(['HIGH'],['HIGH']),null);
});
test('protected addresses, mapped addresses and local interfaces never become preview blocks',()=>{
  const policy=createPolicy({AIMMS_PROTECTED_IPS:'192.0.2.0/24'},{eth0:[{address:'198.51.100.1'}]});
  for(const ip of ['127.0.0.1','::ffff:127.0.0.1','192.0.2.3','198.51.100.1','169.254.1.1','224.0.0.1','0.0.0.0','::1','invalid'])assert.equal(policy.evaluate(ip,1000).action,'SKIP');
  assert.equal(policy.evaluate('198.51.100.2',89).action,'SKIP');
  assert.deepEqual(policy.evaluate('198.51.100.2',1000),{action:'WOULD_BLOCK',source_ip:'198.51.100.2',ban_duration_s:300,mode:'dry-run'});
});
test('live mode and unsafe duration are rejected',()=>{
  assert.throws(()=>createPolicy({AIMMS_MITIGATION_MODE:'live'},{}));
  assert.throws(()=>createPolicy({AIMMS_TEMP_BAN_SECONDS:'301'},{}));
  assert.throws(()=>createPolicy({AIMMS_PROTECTED_IPS:'bad'},{}));
});
test('collector configuration rejects cleartext remote URLs and embedded credentials',()=>{
  assert.throws(()=>collectorConfig({...roleTokens,AIMMS_API_BASE:'http://192.0.2.1:3000'}));
  assert.throws(()=>collectorConfig({...roleTokens,AIMMS_API_BASE:'https://user@example.test'}));
  assert.equal(collectorConfig({...roleTokens,AIMMS_API_BASE:'https://example.test'}).base,'https://example.test');
});
test('auth log parser avoids raw messages and supports invalid-user SSH records',()=>{
  assert.deepEqual(parseFailedLogin('sshd: Failed password for invalid user guest from 192.0.2.1 port 1234 ssh2'),{event_type:'failed_login',source_ip:'192.0.2.1',username:'guest',message:'SSH authentication failed'});
  assert.equal(parseFailedLogin('Failed password for guest from invalid port 1234'),null);
});

test('HTTP authorization, validation, prepared values, dry-run and failure handling using fake DB',async(t)=>{
  t.mock.method(require('node:os'),'networkInterfaces',()=>({}));
  const calls=[];
  const dbPath=require.resolve('../database/db');
  const db={
    async lockedTransaction(name,fn){return fn(this);},
    async query(sql,params){calls.push({sql,params}); if(sql.includes('FROM incidents')&&params?.[0]===13)throw Error('private DB diagnostic');return [[]];},
    async execute(sql,params){calls.push({sql,params});const now=new Date().toISOString().slice(0,19).replace('T',' ');if(sql.startsWith('UPDATE mitigation_previews'))return [{affectedRows:0}];return [sql.includes('FROM risk_scores')?[{source_ip:'198.51.100.50',total_score:100,risk_level:'CRITICAL',latest_evidence_at:now,last_calculated:now}]:[]];}
  };
  require.cache[dbPath]={id:dbPath,filename:dbPath,loaded:true,exports:db};
  const {createApp}=require('../backend/server');
  const server=createApp(tokens).listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const origin='http://127.0.0.1:'+server.address().port;
  const request=(path,role,method='GET',body)=>fetch(origin+path,{method,headers:{...(role?{Authorization:'Bearer '+roleTokens['AIMMS_'+role+'_TOKEN']}:{}),...(body!==undefined?{'Content-Type':'application/json'}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{})});
  assert.equal((await request('/')).status,200);
  for(const route of ['/api/incidents','/api/profiles','/api/anomalies','/api/risk-scores','/api/mitigations/config'])assert.equal((await request(route)).status,401);
  assert.equal((await request('/api/incidents','AGENT')).status,403);
  assert.equal((await request('/api/mitigations/run','ANALYST','POST')).status,403);
  assert.equal((await request('/api/network-event/','ADMIN','POST',{events:[]})).status,403);
  assert.equal((await request('/event','ADMIN','POST',{})).status,403);
  const before=calls.length;
  assert.equal((await request('/event','AGENT','POST',{event_type:'failed_login',source_ip:{}})).status,400);
  assert.equal((await request('/api/network-event','AGENT','POST',{events:[null]})).status,400);
  assert.equal((await request('/api/incidents?limit=-1','ANALYST')).status,400);
  assert.equal((await request('/api/risk-scores?level[]=HIGH','ANALYST')).status,400);
  assert.equal((await request('/api/profiles/not-ip','ANALYST')).status,400);
  assert.equal(calls.length,before);
  assert.equal((await request('/event','AGENT','POST',{event_type:'failed_login',source_ip:'192.0.2.1',username:"O'Neil"})).status,201);
  assert.deepEqual(calls.at(-1).params.slice(0,4),['failed_login','192.0.2.1',"O'Neil",null]);
  assert.equal((await request('/api/network-event','AGENT','POST',{events:[{source_ip:'192.0.2.1',dest_ip:'192.0.2.2',port:22,protocol:'TCP'}]})).status,201);
  assert.equal(calls.at(-1).params.length,8);
  assert.equal((await request('/api/mitigations/unblock/192.0.2.1','ADMIN','POST')).status,404);
  const preview=await request('/api/mitigations/run','ADMIN','POST');
  assert.equal(preview.status,200);
  assert.equal((await preview.json()).decisions[0].action,'WOULD_BLOCK');
  assert.ok(!calls.some(c=>/INSERT INTO mitigations/i.test(c.sql)));
  const error=await request('/api/incidents?limit=13','ANALYST');
  assert.equal(error.status,500);
  assert.ok(!(await error.text()).includes('private DB diagnostic'));
  assert.equal((await request('/event','AGENT','POST',{message:'x'.repeat(270000)})).status,413);
});
