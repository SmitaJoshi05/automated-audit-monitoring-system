'use strict';
const fs=require('node:fs');
const path=require('node:path');
const dotenv=require('dotenv');
const ROOT=path.resolve(__dirname,'..');
const DB_KEYS=['DB_HOST','DB_PORT','DB_USER','DB_PASSWORD','DB_NAME','DB_SSL_CA','DB_SERVER_PUBLIC_KEY'];
const API_KEYS=['AIMMS_BIND_HOST','AIMMS_PORT','AIMMS_API_BASE','AIMMS_AGENT_TOKEN','AIMMS_ANALYST_TOKEN','AIMMS_ADMIN_TOKEN'];
const POLICY_KEYS=['AIMMS_MITIGATION_MODE','AIMMS_BLOCK_THRESHOLD','AIMMS_TEMP_BAN_SECONDS','AIMMS_PROTECTED_IPS'];
const COLLECTOR_KEYS=['AIMMS_AGENT_TOKEN','AIMMS_API_BASE','AIMMS_PORT','AIMMS_AUTH_LOG'];
const SUPERVISOR_KEYS=['AIMMS_START_COLLECTORS','AIMMS_PYTHON','AIMMS_AGENT_ENV_FILE','AIMMS_AGGREGATOR_ENV_FILE'];
function resolveProjectPath(value){return path.resolve(ROOT,value);}
function loadEnvironment(keys,{env=process.env,file=env.AIMMS_ENV_FILE}={}){
    const selected=resolveProjectPath(file||'.env');
    if(!fs.existsSync(selected)){
        if(file)throw new Error('Configured environment file does not exist');
        return env;
    }
    const stat=fs.statSync(selected);
    if(!stat.isFile())throw new Error('Environment path is not a regular file');
    if(process.platform!=='win32'&&(stat.mode&0o077))throw new Error('Environment file must be private (chmod 600)');
    const values=dotenv.parse(fs.readFileSync(selected));
    for(const key of keys)if(env[key]===undefined&&Object.hasOwn(values,key))env[key]=values[key];
    return env;
}
function port(value,name,fallback){
    const raw=value??String(fallback);
    if(!/^\d{1,5}$/.test(raw)||Number(raw)<1||Number(raw)>65535)throw new Error('Invalid '+name);
    return Number(raw);
}
function apiSettings(env=process.env){
    const host=env.AIMMS_BIND_HOST||'127.0.0.1';
    if(!['127.0.0.1','::1'].includes(host))throw new Error('API must bind to loopback');
    const apiPort=port(env.AIMMS_PORT,'AIMMS_PORT',3000);
    return {host,port:apiPort,healthURL:'http://'+(host==='::1'?'[::1]':host)+':'+apiPort+'/'};
}
function dbSettings(env=process.env,{admin=false}={}){
    const userKey=admin?'DB_INIT_USER':'DB_USER',passwordKey=admin?'DB_INIT_PASSWORD':'DB_PASSWORD';
    for(const key of ['DB_HOST','DB_NAME',userKey,passwordKey])
        if(typeof env[key]!=='string'||env[key].length===0)throw new Error('Missing database configuration: '+key);
    if(!/^[A-Za-z0-9_]{1,64}$/.test(env.DB_NAME))throw new Error('Invalid DB_NAME (letters, digits, underscores only)');
    if(!admin&&env[userKey].toLowerCase()==='root')throw new Error('Use a restricted application database account');
    if(/^(replace_with_|placeholder)/i.test(env[passwordKey]))throw new Error('Replace the example database password');
    if(!['localhost','127.0.0.1','::1'].includes(env.DB_HOST)&&!env.DB_SSL_CA)throw new Error('Remote database requires DB_SSL_CA');
    // Pin the MySQL RSA authentication key out of band. Never enable untrusted key retrieval.
    let serverPublicKey;
    if(env.DB_SERVER_PUBLIC_KEY){
        const pem=fs.readFileSync(resolveProjectPath(env.DB_SERVER_PUBLIC_KEY),'utf8');
        if(!/^-----BEGIN (?:RSA )?PUBLIC KEY-----/.test(pem)||require('node:crypto').createPublicKey(pem).asymmetricKeyType!=='rsa')
            throw new Error('DB_SERVER_PUBLIC_KEY must be a trusted RSA public key');
        serverPublicKey=pem;
    }
    return {host:env.DB_HOST,port:port(env.DB_PORT,'DB_PORT',3306),user:env[userKey],password:env[passwordKey],database:env.DB_NAME,
        connectTimeout:5000,timezone:'Z',dateStrings:true,allowPublicKeyRetrieval:false,
        ...(serverPublicKey?{serverPublicKey}:{}),
        ...(env.DB_SSL_CA?{ssl:{ca:fs.readFileSync(resolveProjectPath(env.DB_SSL_CA)),rejectUnauthorized:true,verifyIdentity:true}}:{})};
}
module.exports={ROOT,DB_KEYS,API_KEYS,POLICY_KEYS,COLLECTOR_KEYS,SUPERVISOR_KEYS,resolveProjectPath,loadEnvironment,port,apiSettings,dbSettings};
