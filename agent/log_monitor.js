const {spawn}=require('node:child_process');
const readline=require('node:readline');
const {randomUUID}=require('node:crypto');
const {canonicalIP}=require('../security/api');
const {collectorConfig}=require('../security/collector');
const axios=require('axios');
function parseFailedLogin(line){
    const match=/Failed password for (?:invalid user )?([^\s]+) from (\S+) port \d+/.exec(line);
    if(!match)return null;
    const ip=canonicalIP(match[2]);
    if(!ip||match[1].length>128)return null;
    return {event_type:'failed_login',source_ip:ip,username:match[1],message:'SSH authentication failed'};
}
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function deliver(event,post,{attempts=5,pause=sleep}={}){
    // Stable identity and observation time across ambiguous network failures.
    const payload={...event,event_id:event.event_id||randomUUID(),timestamp:event.timestamp||new Date().toISOString().slice(0,19)+'Z'};
    for(let i=0;i<attempts;i++){
        try{
            const response=await post(payload);
            if(response.status>=200&&response.status<300)return true;
            if(response.status!==429&&response.status<500)return false;
        }catch(error){
            const code=error.response?.status;
            if(code&&code!==429&&code<500)return false;
        }
        if(i+1<attempts)await pause(Math.min(30000,1000*2**i));
    }
    return false;
}
async function main(){
    const {base,token}=collectorConfig();
    let stopped=false,tail;
    for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{stopped=true;tail?.kill();});
    while(!stopped){
        tail=spawn('tail',['-n','0','-F','--',process.env.AIMMS_AUTH_LOG||'/var/log/auth.log'],{stdio:['ignore','pipe','pipe']});
        tail.stderr.on('data',()=>console.error('Authentication log reader reported a problem'));
        tail.on('error',()=>console.error('Authentication log reader failed'));
        const lines=readline.createInterface({input:tail.stdout,crlfDelay:Infinity});
        for await(const line of lines){
            if(stopped)break;
            const event=parseFailedLogin(line);if(!event)continue;
            const sent=await deliver(event,payload=>axios.post(base+'/event',payload,{headers:{Authorization:'Bearer '+token},timeout:5000,maxRedirects:0,maxContentLength:16384,maxBodyLength:8192,proxy:false}));
            if(!sent)console.error('Authentication event dropped after bounded delivery attempts');
        }
        if(!stopped){console.error('Authentication log reader ended; restarting');await sleep(5000);}
    }
}
if(require.main===module)main().catch(()=>{console.error('Collector startup failed');process.exitCode=1;});
module.exports={parseFailedLogin,deliver};
