'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {authEvent,networkEvents}=require('../security/api');
const {observe,empty}=require('../behavioral-profiling/behavioralProfiler');
const {scoreEvidence}=require('../risk-scoring/riskScorer');
const {transitionPreview}=require('../mitigation/mitigationEngine');
const {createPolicy}=require('../mitigation/policy');
const {sqlTime}=require('../workers/windows');
const {deliver,parseFailedLogin}=require('../agent/log_monitor');
const now=Date.UTC(2026,0,1,12);
const ip='192.0.2.10';

test('API rejects future, expired, non-calendar timestamps and control characters',()=>{
    const base={event_type:'failed_login',source_ip:ip,event_id:randomUUID()};
    for(const timestamp of [sqlTime(Date.now()+120000),sqlTime(Date.now()-90000000),'2026-02-30 12:00:00'])
        assert.equal(authEvent({...base,timestamp}),null);
    for(const username of ['a\nb','a\u0000b','a\r','a'.repeat(129)])
        assert.equal(authEvent({...base,username}),null);
    assert.equal(authEvent({...base,timestamp:sqlTime(Date.now()-1000)})[4],base.event_id);
});
test('network event batch is all-or-nothing at numeric and protocol boundaries',()=>{
    const valid={source_ip:ip,dest_ip:'192.0.2.20',port:65535,protocol:'UDP',packet_length:65535,connection_attempt:true};
    assert.equal(networkEvents({events:[valid]})[0][2],65535);
    for(const override of [{port:0},{port:65536},{port:1.5},{packet_length:0},{packet_length:65536},{protocol:'udp'},{connection_attempt:1}])
        assert.equal(networkEvents({events:[valid,{...valid,...override}]}),null);
});
test('cold-start boundary is strict; known rule activity cannot poison the baseline',()=>{
    for(const [kind,value,count] of [['login',6,'total_observations'],['network',15,'net_observations']]){
        const result=observe(empty(),kind,value,12);
        assert.equal(result.anomalies.length,0);
        assert.equal(result.profile[count],0);
        assert.equal(observe(empty(),kind,value+1,12).anomalies.length,1);
    }
});
test('risk thresholds and unknown evidence remain deterministic',()=>{
    const row=(kind,i)=>({kind,window_start:sqlTime(now+i*60000),detected_at:sqlTime(now+(i+1)*60000)});
    assert.equal(scoreEvidence([row('UNKNOWN',0)]).total_score,0);
    assert.equal(scoreEvidence([row('ODD_HOUR',0),row('ODD_HOUR',1)]).total_score,15);
    assert.equal(scoreEvidence([row('BRUTE_FORCE',0),row('PORT_SCAN',0)]).risk_level,'MEDIUM');
    assert.equal(scoreEvidence([row('BRUTE_FORCE',0),row('PORT_SCAN',0),row('BRUTE_FORCE',1)]).risk_level,'HIGH');
    const evidence=[row('LOGIN_SPIKE',0),row('PORT_SPIKE',0),row('LOGIN_SPIKE',1),row('PORT_SPIKE',1)];
    assert.equal(scoreEvidence(evidence).risk_level,'CRITICAL');
    assert.deepEqual(scoreEvidence(evidence),scoreEvidence(evidence.toReversed()));
});
test('preview cannot start on future evidence, stale score, protected subnet, or IPv6',()=>{
    const policy=createPolicy({AIMMS_PROTECTED_IPS:'198.51.100.0/24'},{});
    const candidate={source_ip:ip,total_score:100,latest_evidence_at:sqlTime(now),last_calculated:sqlTime(now)};
    for(const patch of [{latest_evidence_at:sqlTime(now+1000)},{last_calculated:sqlTime(now-61000)},{source_ip:'198.51.100.7'},{source_ip:'2001:db8::1'}])
        assert.equal(transitionPreview(null,{...candidate,...patch},policy,now),null);
    const active=transitionPreview(null,candidate,policy,now);
    assert.equal(active.state,'ACTIVE');
    assert.equal(transitionPreview(active,{...candidate,last_calculated:sqlTime(now+1000)},policy,now+1000),null);
    assert.equal(transitionPreview(active,candidate,policy,now+300000).state,'EXPIRED');
});
test('collector exhausts bounded retry and rejects malformed input logs',async()=>{
    let calls=0;const delays=[];
    assert.equal(await deliver({source_ip:ip},async()=>{calls++;throw Error('fixture');},{attempts:3,pause:async ms=>delays.push(ms)}),false);
    assert.equal(calls,3);assert.deepEqual(delays,[1000,2000]);
    assert.equal(parseFailedLogin('Accepted password for sample from 192.0.2.10 port 1234'),null);
});
