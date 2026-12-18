#!/usr/bin/env node
'use strict';
// Historical live-attack runner replaced by synthetic, isolated regression tests.
// Git history retains the original implementation. No attack tools or firewall commands run.
const {spawnSync}=require('node:child_process');
const path=require('node:path');
if(require.main===module){
    if(process.argv.length!==2){
        console.error('Run without arguments for isolated tests. For the disposable MySQL test, see docs/testing.md.');
        process.exitCode=1;
    }else{
        const result=spawnSync(process.execPath,['--test','tests/*.test.js'],{cwd:path.resolve(__dirname,'..'),stdio:'inherit'});
        process.exitCode=result.status??1;
    }
}
