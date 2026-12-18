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
            queueLimit:50,connectTimeout:5000,timezone:'Z',
            ...(process.env.DB_SSL_CA ? {ssl:{ca:require('node:fs').readFileSync(process.env.DB_SSL_CA),rejectUnauthorized:true,verifyIdentity:true}} : {})
        });
    }
    return pool;
}
module.exports = {
    query:(...args)=>getPool().query(...args),
    execute:(...args)=>getPool().execute(...args),
    async checkReady(){ const conn=await getPool().getConnection();conn.release(); },
    async end(){ if(pool) await pool.end(); }
};
