const {BlockList,isIP} = require('node:net');
const os = require('node:os');
const {canonicalIP} = require('../security/api');

function createPolicy(env=process.env, interfaces=os.networkInterfaces()) {
    if (env.AIMMS_MITIGATION_MODE && env.AIMMS_MITIGATION_MODE !== 'dry-run')
        throw new Error('Live mitigation is unavailable until rule ownership and reconciliation are validated.');
    const protectedIPs = new BlockList();
    for (const [ip,bits] of [['0.0.0.0',8],['127.0.0.0',8],['169.254.0.0',16],['224.0.0.0',4],['240.0.0.0',4],['::',128],['::1',128],['fe80::',10],['ff00::',8]]) {
        protectedIPs.addSubnet(ip,bits,isIP(ip)===4?'ipv4':'ipv6');
    }
    for (const item of [...Object.values(interfaces).flat().map(i=>i.address).filter(Boolean),...(env.AIMMS_PROTECTED_IPS||'').split(',').map(x=>x.trim()).filter(Boolean)]) {
        const [addr,prefix,...rest] = item.split('/');
        const ip=canonicalIP(addr);
        if (!ip || rest.length) throw new Error('Invalid protected IP or CIDR');
        const family=isIP(ip)===4?'ipv4':'ipv6';
        if(prefix===undefined) protectedIPs.addAddress(ip,family);
        else {
            if(!/^\d{1,3}$/.test(prefix)||canonicalIP(addr)!==addr && isIP(addr)!==isIP(ip)) throw new Error('Invalid protected CIDR');
            protectedIPs.addSubnet(ip,Number(prefix),family);
        }
    }
    const threshold=Number(env.AIMMS_BLOCK_THRESHOLD||90), duration=Number(env.AIMMS_TEMP_BAN_SECONDS||300);
    if(!Number.isInteger(threshold)||threshold<90||!Number.isInteger(duration)||duration<1||duration>300) throw new Error('Invalid mitigation threshold or duration');
    return {
        threshold,duration,
        evaluate(value,score) {
            const ip=canonicalIP(value);
            if (!ip || isIP(ip)!==4) return {action:'SKIP',reason:'Invalid or unsupported mitigation address'};
            if(protectedIPs.check(ip,'ipv4')) return {action:'SKIP',source_ip:ip,reason:'Protected address'};
            if(!Number.isFinite(Number(score))||Number(score)<threshold) return {action:'SKIP',source_ip:ip,reason:'Below threshold'};
            return {action:'WOULD_BLOCK',source_ip:ip,ban_duration_s:duration,mode:'dry-run'};
        }
    };
}
module.exports={createPolicy};
