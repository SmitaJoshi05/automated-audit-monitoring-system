'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const mysql=require('mysql2/promise');
const {DB_KEYS,loadEnvironment,dbSettings,resolveProjectPath}=require('../config/environment');
async function initializeEmptyDatabase(conn,database,schema){
    if(!/^[A-Za-z0-9_]{1,64}$/.test(database))throw new Error('Invalid database name');
    const lock=crypto.createHash('sha256').update(database+':aimms_schema_init').digest('hex');
    const [locked]=await conn.execute('SELECT GET_LOCK(?,0) AS acquired',[lock]);
    if(Number(locked[0]?.acquired)!==1)throw new Error('Schema initialization is already running or lock unavailable');
    try{
        const [current]=await conn.query('SELECT DATABASE() AS name');
        if(current[0]?.name!==database)throw new Error('Connected database does not match DB_NAME');
        const [rows]=await conn.execute('SELECT COUNT(*) AS object_count FROM information_schema.tables WHERE table_schema=?',[database]);
        if(Number(rows[0]?.object_count)!==0)throw new Error('Refusing to initialize a non-empty database');
        // Local, version-controlled SQL only. Never use user input as executable SQL.
        await conn.query(schema);
        const [versions]=await conn.query('SELECT version FROM schema_migrations');
        if(versions.length!==1||Number(versions[0].version)!==1)throw new Error('Schema marker missing or invalid');
    }finally{await conn.execute('SELECT RELEASE_LOCK(?)',[lock]);}
}
async function main(){
    loadEnvironment(DB_KEYS); // admin credentials must be explicitly provided in process environment
    if(process.env.AIMMS_CONFIRM_EMPTY_DATABASE!==process.env.DB_NAME)throw new Error('Set AIMMS_CONFIRM_EMPTY_DATABASE to the exact new empty DB_NAME');
    const settings=dbSettings(process.env,{admin:true});
    const conn=await mysql.createConnection({...settings,multipleStatements:true});
    try{
        await initializeEmptyDatabase(conn,settings.database,fs.readFileSync(resolveProjectPath('database/schema.sql'),'utf8'));
        console.log('AIMMS schema version 1 initialized');
    }finally{await conn.end();}
}
if(require.main===module)main().catch(()=>{console.error('Schema initialization failed. Check the empty target database, admin credentials, confirmation and setup guide. Existing data was not intentionally altered. DDL may have partially applied to a new database.');process.exitCode=1;});
module.exports={initializeEmptyDatabase};
