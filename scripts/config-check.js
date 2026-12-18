'use strict';
const {resolveProjectPath,loadEnvironment,DB_KEYS,API_KEYS,POLICY_KEYS,SUPERVISOR_KEYS,dbSettings,apiSettings}=require('../config/environment');
const {loadTokens}=require('../security/api');
const {createPolicy}=require('../mitigation/policy');
function check(){
    loadEnvironment([...DB_KEYS,...API_KEYS,...POLICY_KEYS,...SUPERVISOR_KEYS]);
    dbSettings();
    loadTokens();
    createPolicy(process.env,{}); // config only: interface enumeration is a runtime check
    if(!['0','1',undefined].includes(process.env.AIMMS_START_COLLECTORS))throw new Error('Invalid collector startup flag');
    const values={
        ...apiSettings(),collectors:process.env.AIMMS_START_COLLECTORS||'0',
        python:process.env.AIMMS_PYTHON||(require('node:fs').existsSync(resolveProjectPath('.venv/bin/python'))?resolveProjectPath('.venv/bin/python'):'python3'),
        agentFile:process.env.AIMMS_AGENT_ENV_FILE||'',
        aggregatorFile:process.env.AIMMS_AGGREGATOR_ENV_FILE||''
    };
    for(const v of [values.python,values.agentFile,values.aggregatorFile])if(/[\r\n\u0000]/.test(v))throw new Error('Invalid supervisor config');
    if(values.python.includes('/'))values.python=resolveProjectPath(values.python);
    for(const key of ['agentFile','aggregatorFile'])if(values[key])values[key]=resolveProjectPath(values[key]);
    return values;
}
if(require.main===module){
    try{
        const result=check();
        if(process.argv[2]==='--supervisor')console.log([result.healthURL,result.collectors,result.python,result.agentFile,result.aggregatorFile,'END'].join('\n'));
        else if(process.argv[2]==='--health-url')console.log(result.healthURL);
        else console.log('AIMMS configuration is valid (offline check; no database or network access)');
    }catch(error){console.error('Invalid AIMMS configuration; check required settings, private file permissions, TLS CA, and placeholder values.');process.exitCode=1;}
}
module.exports={check};
