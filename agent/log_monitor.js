const {spawn} = require('node:child_process');
const readline = require('node:readline');
const {canonicalIP} = require('../security/api');
const {collectorConfig} = require('../security/collector');
const axios = require('axios');

function parseFailedLogin(line) {
    const match = /Failed password for (?:invalid user )?([^\s]+) from (\S+) port \d+/.exec(line);
    if (!match) return null;
    const ip=canonicalIP(match[2]);
    if (!ip || match[1].length>128) return null;
    // Keep a bounded, normalized message instead of retaining a raw log line.
    return {event_type:'failed_login',source_ip:ip,username:match[1],message:'SSH authentication failed'};
}
async function main(){
    const {base,token}=collectorConfig();
    const tail=spawn('tail',['-n','0','-F','--',process.env.AIMMS_AUTH_LOG||'/var/log/auth.log'],{stdio:['ignore','pipe','ignore']});
    tail.on('error',()=>{console.error('Authentication log reader failed');process.exitCode=1;});
    tail.on('exit',code=>{if(code!==0)process.exitCode=1;});
    const lines=readline.createInterface({input:tail.stdout,crlfDelay:Infinity});
    for await (const line of lines){
        const event=parseFailedLogin(line);
        if(!event)continue;
        try{await axios.post(base+'/event',event,{headers:{Authorization:'Bearer '+token},timeout:5000,maxRedirects:0,maxContentLength:16384,maxBodyLength:8192,proxy:false});}
        catch{console.error('Authentication event delivery failed');}
    }
}
if(require.main===module)main().catch(()=>{console.error('Collector startup failed');process.exitCode=1;});
module.exports={parseFailedLogin};
