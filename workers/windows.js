const db=require('../database/db');
const MINUTE=60000, GRACE_MS=30000, MAX_WINDOWS=10;
const sqlTime=ms=>new Date(ms).toISOString().slice(0,19).replace('T',' ');
function utcMs(str){return str instanceof Date?str.getTime():Date.parse(String(str).replace(' ','T').replace(/Z?$/,'Z'));}
function closedEnd(now){return Math.floor((now-GRACE_MS)/MINUTE)*MINUTE;}
async function runWindows(name,processWindow,{database=db,now=Date.now,maxWindows=MAX_WINDOWS}={}){
    // One short transaction per window. Checkpoint and all writes commit together.
    const end=closedEnd(now());
    let processed=0;
    for(let i=0;i<maxWindows;i++){
        const result=await database.lockedTransaction(name,async conn=>{
            const [rows]=await conn.execute('SELECT next_window FROM worker_checkpoints WHERE worker_name=? FOR UPDATE',[name]);
            const start=rows.length?utcMs(rows[0].next_window):end-MINUTE;
            if(!Number.isFinite(start)||start%MINUTE!==0)throw Error('Invalid window checkpoint');
            if(start+MINUTE>end)return {done:true};
            await processWindow(conn,sqlTime(start),sqlTime(start+MINUTE));
            await conn.execute('INSERT INTO worker_checkpoints(worker_name,next_window) VALUES (?,?) ON DUPLICATE KEY UPDATE next_window=VALUES(next_window)',[name,sqlTime(start+MINUTE)]);
            return {done:false};
        });
        if(result.busy)return {busy:true,processed};
        if(result.done)break;
        processed++;
    }
    return {processed,busy:false};
}
function poll(label,run,interval){
    let stopped=false,timer,inFlight=false;
    async function tick(){
        inFlight=true;
        try{await run();}catch{console.error('['+label+'] processing failed');}
        finally{inFlight=false;}
        if(!stopped)timer=setTimeout(tick,interval);else await db.end();
    }
    for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{stopped=true;clearTimeout(timer);if(!inFlight)db.end().catch(()=>{});});
    tick();
}
module.exports={MINUTE,GRACE_MS,sqlTime,utcMs,closedEnd,runWindows,poll};
