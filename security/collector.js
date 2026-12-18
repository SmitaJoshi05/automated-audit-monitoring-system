const {loadEnvironment,COLLECTOR_KEYS,port}=require('../config/environment');
loadEnvironment(COLLECTOR_KEYS);
function collectorConfig(env=process.env){
    const token=env.AIMMS_AGENT_TOKEN;
    if(!token||!/^[A-Za-z0-9_-]{32,256}$/.test(token)||/^(replace|change|example|placeholder)/i.test(token))throw new Error('Configure AIMMS_AGENT_TOKEN');
    const url=new URL(env.AIMMS_API_BASE||'http://127.0.0.1:'+port(env.AIMMS_PORT,'AIMMS_PORT',3000));
    if(url.username||url.password||url.search||url.hash||url.pathname!=='/'||
        !(url.protocol==='https:'||(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname))))throw new Error('Unsafe collector API URL');
    return {base:url.origin,token};
}
module.exports={collectorConfig};
