import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {getOrInitPersistentJwtSecret} from '../src/serverfull/jwtSecret';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dns-secret-'));const file=path.join(dir,'.jwt_secret');const original=process.env.JWT_SECRET;
try {
 delete process.env.JWT_SECRET;
 const first=getOrInitPersistentJwtSecret(dir);assert.match(first,/^[a-f0-9]{64}$/);assert.equal(getOrInitPersistentJwtSecret(dir),first);
 assert.equal(fs.statSync(file).mode&0o777,0o600);
 fs.writeFileSync(file,'weak-secret',{mode:0o600});assert.throws(()=>getOrInitPersistentJwtSecret(dir));assert.equal(fs.readFileSync(file,'utf8'),'weak-secret');
 fs.writeFileSync(file,first);fs.chmodSync(file,0o644);assert.throws(()=>getOrInitPersistentJwtSecret(dir));fs.chmodSync(file,0o600);
 fs.renameSync(file,file+'.original');fs.symlinkSync(file+'.original',file);assert.throws(()=>getOrInitPersistentJwtSecret(dir));assert.equal(fs.readFileSync(file+'.original','utf8'),first);fs.unlinkSync(file);
 process.env.JWT_SECRET='your_secure_random_string_here';assert.throws(()=>getOrInitPersistentJwtSecret(dir));
 process.env.JWT_SECRET='a'.repeat(31);assert.throws(()=>getOrInitPersistentJwtSecret(dir));
 process.env.JWT_SECRET='synthetic-explicit-signing-secret-'.repeat(2);assert.equal(getOrInitPersistentJwtSecret(dir),process.env.JWT_SECRET);
 console.log('Persistent signing key survives restart; weak/corrupt/permissive/symlink secrets fail closed without replacement');
} finally {if(original===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=original;fs.rmSync(dir,{recursive:true,force:true})}
