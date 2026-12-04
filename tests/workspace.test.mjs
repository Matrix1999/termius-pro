import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
test('workspace link, unlock token and password survive process restart; unlink and lock revoke saved state',()=>{
 const dir=mkdtempSync(path.join(tmpdir(),'matrix-vault-test-'));
 const env={...process.env,MATRIX_DATA_DIR:dir};delete env.MATRIX_PASSWORD;
 const run=(code)=>{const r=spawnSync(process.execPath,['--import','tsx','--input-type=module','-e',"import * as v from './server/workspace.ts';"+code],{env,encoding:'utf8'});assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);};
 try{
 const initial=run("v.persist({host:'example.invalid',port:22,username:'tester',auth:'password',secret:'unique-test-secret',fingerprint:'SHA256:test',terminalId:'00112233445566778899aabbccddeeff'});console.log(JSON.stringify({token:v.issue(),password:v.password}));");
 const raw=readFileSync(path.join(dir,'workspace.enc'));assert.equal(raw.includes(Buffer.from('unique-test-secret')),false);assert.equal(raw.includes(Buffer.from(initial.token)),false);assert.equal(statSync(path.join(dir,'vault.key')).mode&0o777,0o600);
 const restored=run("console.log(JSON.stringify({valid:v.authenticate("+JSON.stringify(initial.token)+"),password:v.password,link:v.linked()}));");
 assert.equal(restored.valid,true);assert.equal(restored.password,initial.password);assert.equal(restored.link.secret,'unique-test-secret');assert.equal(restored.link.fingerprint,'SHA256:test');
 run("v.revoke();console.log(JSON.stringify(true));");
 const locked=run("console.log(JSON.stringify({valid:v.authenticate("+JSON.stringify(initial.token)+"),linked:!!v.linked()}));");
 assert.equal(locked.valid,false);assert.equal(locked.linked,true);
 run("v.persist(undefined);console.log(JSON.stringify(true));");
 assert.equal(run("console.log(JSON.stringify(!!v.linked()));"),false);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
