const path = require('node:path');
require('dotenv').config({path:path.resolve(__dirname,'../.env'),quiet:true});
const mysql = require('mysql2/promise');
let pool;
function getPool() {
    if (!pool) {
        for (const key of ['DB_HOST','DB_USER','DB_PASSWORD','DB_NAME']) {
            if (!process.env[key]) throw new Error('Missing database configuration: '+key);
        }
        if (!['localhost','127.0.0.1','::1'].includes(process.env.DB_HOST) && !process.env.DB_SSL_CA) throw new Error('Remote database requires DB_SSL_CA');
        pool = mysql.createPool({
            host:process.env.DB_HOST,user:process.env.DB_USER,password:process.env.DB_PASSWORD,
            database:process.env.DB_NAME,waitForConnections:true,connectionLimit:10,
            queueLimit:50,connectTimeout:5000,timezone:'Z',dateStrings:true,
            ...(process.env.DB_SSL_CA ? {ssl:{ca:require('node:fs').readFileSync(process.env.DB_SSL_CA),rejectUnauthorized:true,verifyIdentity:true}} : {})
        });
    }
    return pool;
}
module.exports = {
    query:(...args)=>getPool().query(...args),
    execute:(...args)=>getPool().execute(...args),
    async checkReady(){
        const conn=await getPool().getConnection();
        try{
            // Fail early on the legacy schema rather than silently running incompatible workers.
            for(const sql of [
                'SELECT event_id,created_at FROM events LIMIT 0',
                'SELECT event_id,packet_length,connection_attempt FROM network_events LIMIT 0',
                'SELECT window_start,detected_at FROM incidents LIMIT 0',
                'SELECT window_start,detected_at FROM anomalies LIMIT 0',
                'SELECT source_ip,total_observations,net_observations FROM user_profiles LIMIT 0',
                'SELECT latest_evidence_at,total_score FROM risk_scores LIMIT 0',
                'SELECT id,action FROM mitigations LIMIT 0',
                'SELECT source_ip,evidence_at,state FROM mitigation_previews LIMIT 0',
                'SELECT window_start,known_byte_packets FROM traffic_summary LIMIT 0',
                'SELECT worker_name,next_window FROM worker_checkpoints LIMIT 0'
            ]) await conn.query(sql);
        }finally{conn.release();}
    },
    async lockedTransaction(name, fn) {
        if (!/^[a-z_]{1,32}$/.test(name)) throw new Error('Invalid worker name');
        const conn=await getPool().getConnection();
        let locked=false, destroyed=false;
        const lockName=require('node:crypto').createHash('sha256').update(process.env.DB_NAME+':'+name).digest('hex');
        try {
            const [rows]=await conn.execute('SELECT GET_LOCK(?, 0) AS acquired',[lockName]);
            locked=Number(rows[0].acquired)===1;
            if(!locked) return {busy:true};
            await conn.query("SET time_zone = '+00:00'");
            await conn.beginTransaction();
            try { const result=await fn(conn);await conn.commit();return result; }
            catch(error){await conn.rollback();throw error;}
        }finally{
            try{if(locked)await conn.execute('SELECT RELEASE_LOCK(?)',[lockName]);}catch{conn.destroy();destroyed=true;throw new Error('Worker lock release failed');}
            finally{if(!destroyed)conn.release();}
        }
    },
    async end(){ if(pool) await pool.end(); }
};
