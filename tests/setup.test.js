'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {loadEnvironment,dbSettings,apiSettings}=require('../config/environment');
const {initializeEmptyDatabase}=require('../scripts/init-db');
const valid={DB_HOST:'127.0.0.1',DB_NAME:'aimms_fixture',DB_USER:'fixture_app',DB_PASSWORD:crypto.randomBytes(24).toString('hex')};
function fixture(t,content){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'aimms-config-test-'));
    t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    const file=path.join(dir,'.env');fs.writeFileSync(file,content,{mode:0o600});return file;
}
test('dotenv configuration is scoped, portable, literal and environment-first',t=>{
    const file=fixture(t,'DB_PORT=3307\nAIMMS_AGENT_TOKEN=fixture\nDB_NAME=fixture\nDB_PASSWORD="literal\u0024VALUE"\n');
    const env={DB_PORT:'3308'};
    loadEnvironment(['DB_PORT','DB_NAME','DB_PASSWORD'],{file,env});
    assert.deepEqual(env,{DB_PORT:'3308',DB_NAME:'fixture',DB_PASSWORD:'literal$VALUE'});
    assert.throws(()=>loadEnvironment([],{file:file+'.missing',env:{}}),/does not exist/);
});
test('private configuration file permissions are required',t=>{
    if(process.platform==='win32')return;
    const file=fixture(t,'DB_NAME=fixture\n');
    fs.chmodSync(file,0o644);
    assert.throws(()=>loadEnvironment(['DB_NAME'],{file,env:{}}),/private/);
});
test('settings validate database port, name, restricted user and TLS requirement',t=>{
    assert.equal(dbSettings({...valid,DB_PORT:'3307'}).port,3307);
    for(const patch of [{DB_PORT:'0'},{DB_NAME:'bad-name'},{DB_USER:'root'},{DB_PASSWORD:'replace_with_example'},{DB_HOST:'db.example.test'}])
        assert.throws(()=>dbSettings({...valid,...patch}));
    const {publicKey}=crypto.generateKeyPairSync('rsa',{modulusLength:2048});
    const pem=publicKey.export({type:'spki',format:'pem'});
    const keyPath=fixture(t,pem);
    const pinned=dbSettings({...valid,DB_SERVER_PUBLIC_KEY:keyPath});
    assert.equal(pinned.serverPublicKey,pem);
    assert.equal(pinned.allowPublicKeyRetrieval,false);
    assert.throws(()=>dbSettings({...valid,DB_SERVER_PUBLIC_KEY:keyPath,DB_HOST:'db.example.test'}),/requires DB_SSL_CA/);
    assert.throws(()=>dbSettings({...valid,DB_SERVER_PUBLIC_KEY:fixture(t,'not a key')}),/must be a trusted RSA/);
    assert.equal(dbSettings({...valid,DB_INIT_USER:'init_user',DB_INIT_PASSWORD:valid.DB_PASSWORD},{admin:true}).user,'init_user');
});
test('API startup settings support explicit loopback ports, reject wildcard binding',()=>{
    assert.deepEqual(apiSettings({AIMMS_BIND_HOST:'::1',AIMMS_PORT:'3030'}),{host:'::1',port:3030,healthURL:'http://[::1]:3030/'});
    assert.throws(()=>apiSettings({AIMMS_BIND_HOST:'0.0.0.0'}));
    assert.throws(()=>apiSettings({AIMMS_PORT:'3000.5'}));
});
test('offline supervisor config reads custom port and does not print credentials',t=>{
    const tokens=['AGENT','ANALYST','ADMIN'].map(r=>'AIMMS_'+r+'_TOKEN='+crypto.randomBytes(32).toString('hex'));
    const file=fixture(t,[...Object.entries(valid).map(([k,v])=>k+'='+v),...tokens,'AIMMS_PORT=3311','AIMMS_START_COLLECTORS=1'].join('\n'));
    const output=execFileSync(process.execPath,[path.resolve(__dirname,'../scripts/config-check.js'),'--supervisor'],{cwd:os.tmpdir(),env:{PATH:process.env.PATH,AIMMS_ENV_FILE:file},encoding:'utf8'});
    assert.equal(output.split('\n')[0],'http://127.0.0.1:3311/');
    assert.equal(output.split('\n')[1],'1');
    assert.ok(!output.includes(valid.DB_PASSWORD));
    for(const token of tokens)assert.ok(!output.includes(token.split('=')[1]));
});
function fakeConnection({objects=0,name='aimms_fixture',acquired=1,version=1}={}){
    const calls=[];
    return {calls,async execute(sql,args){calls.push(sql);if(sql.includes('GET_LOCK'))return [[{acquired}]];if(sql.includes('information_schema'))return [[{object_count:objects}]];return [[]];},
      async query(sql){calls.push(sql);if(sql.includes('DATABASE()'))return [[{name}]];if(sql.includes('SELECT version'))return [[{version}]];return [[]];}};
}
test('schema initializer refuses populated or mismatched databases before executing DDL',async()=>{
    for(const conn of [fakeConnection({objects:1}),fakeConnection({name:'other'}),fakeConnection({acquired:0})]){
        await assert.rejects(initializeEmptyDatabase(conn,'aimms_fixture','FIXTURE_DDL'));
        assert.ok(!conn.calls.includes('FIXTURE_DDL'));
    }
});
test('schema initializer applies the local schema only after empty check and verifies marker',async()=>{
    const conn=fakeConnection();
    await initializeEmptyDatabase(conn,'aimms_fixture','FIXTURE_DDL');
    assert.ok(conn.calls.indexOf('FIXTURE_DDL')>conn.calls.findIndex(c=>c.includes('information_schema')));
    assert.match(conn.calls.at(-1),/RELEASE_LOCK/);
    const missing=fakeConnection({version:2});
    await assert.rejects(initializeEmptyDatabase(missing,'aimms_fixture','FIXTURE_DDL'),/marker/);
    assert.match(missing.calls.at(-1),/RELEASE_LOCK/);
});
