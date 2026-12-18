import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { splitSqlStatements } from '../src/lib/turso/sql';
const db=new DatabaseSync(':memory:');
const sql=`CREATE TABLE a(id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE audit(v TEXT);
CREATE/* gap */TRIGGER audit_a AFTER UPDATE ON a BEGIN
 INSERT INTO audit VALUES(CASE WHEN NEW.v='x;END' THEN 'ok' ELSE 'other' END);
 INSERT INTO audit VALUES('second'); -- END; inside comment
END;
INSERT INTO a VALUES(1,'start'); UPDATE a SET v='x;END';`;
const parts=splitSqlStatements(sql);assert.equal(parts.length,5);for(const p of parts) db.exec(p);
assert.deepEqual(db.prepare('SELECT v FROM audit').all().map((r:any)=>r.v),['ok','second']);
const migration=fs.readFileSync('migrations/0086_grandfather_legacy_bound_ap_tokens.sql','utf8');
assert.equal(splitSqlStatements(migration).filter(s=>s.startsWith('CREATE TRIGGER')).length,5);
for(const name of fs.readdirSync('migrations').filter(n=>n.endsWith('.sql'))){assert(splitSqlStatements(fs.readFileSync('migrations/'+name,'utf8')).length>0,name)}
db.close();console.log('PASS trigger splitting, CASE/strings/comments, migration trigger boundaries');
