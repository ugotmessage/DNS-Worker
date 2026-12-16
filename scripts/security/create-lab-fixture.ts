/** Generate synthetic state only into a newly created empty lab directory. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { createSyntheticFixture } from '../research/synthetic_db';
import { buildDNSQuery } from '../../src/utils/dns';
import { encryptEnvelope, decryptEnvelope } from '../../src/utils/envelope';
import { SessionModel } from '../../src/models/session';
import { importJwtSecret, signJWT } from '../../src/lib/jwt';
async function main() {
  const directory = process.argv[2];
  if (!directory || !path.isAbsolute(directory)) throw new Error('Provide an absolute, empty, disposable lab directory');
  fs.mkdirSync(directory, { mode: 0o700 }); // EEXIST is intentional: never overwrite existing data.
  const data = path.join(directory, 'data');
  const fixture = await createSyntheticFixture({tempDir:data,upstreamUrl:'https://dns.google/dns-query'});
  const secret = crypto.randomBytes(32).toString('hex');
  const encrypted = await encryptEnvelope('synthetic-secret-survives-ownership-migration', {KEK_v1:secret}, 'lab');
  if (!encrypted || await decryptEnvelope(encrypted.dataEncrypted, encrypted.dekEncrypted, {KEK_v1:secret},'lab') !== 'synthetic-secret-survives-ownership-migration') throw new Error('Envelope fixture failed');
  await fixture.db.prepare('CREATE TABLE lab_encrypted_fixture (data TEXT, dek TEXT)').run();
  await fixture.db.prepare('INSERT INTO lab_encrypted_fixture VALUES (?,?)').bind(encrypted.dataEncrypted,encrypted.dekEncrypted).run();
  const now = Math.floor(Date.now()/1000);
  const sessionId=crypto.randomBytes(16).toString('hex');
  await new SessionModel(fixture.db).createSession(sessionId,fixture.userId,now,now+7200);
  const appJwt=await signJWT({userId:fixture.userId,role:'admin',sessionId,exp:now+7200},await importJwtSecret(secret));
  const state = {apToken:fixture.accessToken,profileId:fixture.profileId,sessionId,appJwt,queries:{block:Buffer.from(buildDNSQuery('blocked.example','A')).toString('base64url'),pass:Buffer.from(buildDNSQuery('example.com','A')).toString('base64url')}};
  fixture.db.close();
  fs.renameSync(fixture.dbPath,path.join(data,'dns_worker.sqlite'));
  fs.writeFileSync(path.join(data,'.jwt_secret'),secret,{mode:0o600});
  fs.mkdirSync(path.join(data,'snapshots'),{mode:0o700});
  fs.writeFileSync(path.join(data,'snapshots','synthetic-encrypted.json'),JSON.stringify(encrypted),{mode:0o600});
  fs.mkdirSync(path.join(directory,'config'),{mode:0o700});
  fs.writeFileSync(path.join(directory,'config','README'),'Synthetic isolated fixture; no production configuration.\n',{mode:0o600});
  const {publicKey,privateKey}=await generateKeyPair('RS256');
  const jwk={...await exportJWK(publicKey),kid:'isolated-lab',use:'sig',alg:'RS256'};
  const claims={iss:'https://fixture.cloudflareaccess.com',aud:'a'.repeat(64),iat:now,exp:now+7200,email:'fixture@example.com'};
  const token=(overrides:Record<string,unknown>={})=>new SignJWT({...claims,...overrides}).setProtectedHeader({alg:'RS256',kid:'isolated-lab'}).sign(privateKey);
  fs.writeFileSync(path.join(directory,'jwks.json'),JSON.stringify({keys:[jwk]}),{mode:0o644});
  fs.writeFileSync(path.join(directory,'client.json'),JSON.stringify({...state,accessJwt:await token(),wrongAudience:await token({aud:'b'.repeat(64)}),expired:await token({exp:now-1}),otherUser:await token({email:'other@example.com'})}),{mode:0o600});
  console.log('Created synthetic SQLite, encrypted snapshot, signing-key continuity and Access fixtures; no credentials printed');
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
