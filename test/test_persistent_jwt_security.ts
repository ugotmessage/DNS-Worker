import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {getOrInitPersistentJwtSecret} from '../src/serverfull/jwtSecret';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dns-secret-'));const file=path.join(dir,'.jwt_secret');const original=process.env.JWT_SECRET;
try {
 delete process.env.JWT_SECRET;
 const first=getOrInitPersistentJwtSecret(dir);assert.match(first,/^[a-f0-9]{64}$/);assert.equal(getOrInitPersistentJwtSecret(dir),first);
 const fd=fs.openSync(file,fs.constants.O_RDWR | fs.constants.O_NOFOLLOW);
 assert.equal(fs.fstatSync(fd).mode&0o777,0o600);
 fs.ftruncateSync(fd,0);fs.writeSync(fd,'weak-secret',0,'utf8');assert.throws(()=>getOrInitPersistentJwtSecret(dir));const weakBytes=Buffer.alloc(11);fs.readSync(fd,weakBytes,0,11,0);assert.equal(weakBytes.toString(),'weak-secret');
 fs.ftruncateSync(fd,0);fs.writeSync(fd,first,0,'utf8');fs.fchmodSync(fd,0o644);assert.throws(()=>getOrInitPersistentJwtSecret(dir));fs.fchmodSync(fd,0o600);fs.closeSync(fd);
 fs.renameSync(file,file+'.original');fs.symlinkSync(file+'.original',file);assert.throws(()=>getOrInitPersistentJwtSecret(dir));assert.equal(fs.readFileSync(file+'.original','utf8'),first);fs.unlinkSync(file);
 process.env.JWT_SECRET='your_secure_random_string_here';assert.throws(()=>getOrInitPersistentJwtSecret(dir));
 process.env.JWT_SECRET='a'.repeat(31);assert.throws(()=>getOrInitPersistentJwtSecret(dir));
 process.env.JWT_SECRET='synthetic-explicit-signing-secret-'.repeat(2);assert.equal(getOrInitPersistentJwtSecret(dir),process.env.JWT_SECRET);
 console.log('Persistent signing key survives restart; weak/corrupt/permissive/symlink secrets fail closed without replacement');
} finally {if(original===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=original;fs.rmSync(dir,{recursive:true,force:true})}
