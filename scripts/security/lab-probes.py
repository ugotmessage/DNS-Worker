#!/usr/bin/env python3
"""HTTP regressions for disposable loopback lab; prints no credentials or query logs."""
import argparse, base64, http.client, json, struct, pathlib
p=argparse.ArgumentParser();p.add_argument('--fixture',required=True);p.add_argument('--port',type=int,default=18080);p.add_argument('--phase',choices=['active','revoked-ap','revoked-session'],default='active');a=p.parse_args()
f=json.loads(pathlib.Path(a.fixture).read_text());out=[]
def call(host,path,headers=None,method='GET',body=None):
 c=http.client.HTTPConnection('127.0.0.1',a.port,timeout=15)
 h={'Host':host,'X-Forwarded-Proto':'https','X-Http-Version':'2',**(headers or {})}
 c.request(method,path,body=body,headers=h);r=c.getresponse();data=r.read();status=r.status;c.close();return status,data,r.headers

def check(name,host,path,status,headers=None,method='GET',body=None):
 r=call(host,path,headers,method,body);assert r[0]==status,f'{name}: expected {status}, got {r[0]}'
 out.append({'test':name,'status':r[0],'pass':True});return r
access={'Cf-Access-Jwt-Assertion':f['accessJwt']};both={**access,'Authorization':'Bearer '+f['appJwt']}
if a.phase=='active':
 for path in ['/','/api/auth/config','/assets/app.js','/setup.sh']:
  check('public rejects management '+path,'dns.example.com',path,404)
 for path in ['/','/api/auth/config','/assets/app.js','/api/admin/runtime','/api/ws']:
  check('Access missing '+path,'admin.example.com',path,403,{'CF-Access-Authenticated-User-Email':'fixture@example.com','CF-Connecting-IP':'1.1.1.1'})
 for name in ['wrongAudience','expired']:
  check('Access '+name,'admin.example.com','/api/auth/config',403,{'Cf-Access-Jwt-Assertion':f[name]})
 check('Access signature tampered','admin.example.com','/api/auth/config',403,{'Cf-Access-Jwt-Assertion':f['accessJwt'][:-8]+'AAAAAAAA'})
 r=check('signed Access config','admin.example.com','/api/auth/config',200,access)
 assert json.loads(r[1])['registration_enabled'] is False,'Migration must close normal registration'
 check('Access alone cannot administer','admin.example.com','/api/admin/runtime',401,access)
 check('Access plus fresh app session','admin.example.com','/api/admin/runtime',200,both)
 check('unknown host','other.example.com','/',404)
 check('unknown strong AP','dns.example.com','/'+'0'*26+'?dns='+f['queries']['block'],404)
 check('weak legacy token','dns.example.com','/abcde?dns='+f['queries']['block'],404)
 for name in ['block','pass']:
  for method in ['GET','POST']:
   query=f['queries'][name];body=None;headers={};path='/'+f['apToken']
   if method=='GET':path+='?dns='+query
   else:body=base64.urlsafe_b64decode(query+'='*(-len(query)%4));headers['Content-Type']='application/dns-message'
   r=check('authorized '+name+' '+method,'dns.example.com',path,200,headers,method,body)
   assert r[2].get('Content-Type','').startswith('application/dns-message')
   assert len(r[1])>=12 and r[1][3]&15==0,'Expected complete successful DNS wire response'
   assert r[2].get('Cache-Control')=='no-store'
elif a.phase=='revoked-ap':
 check('warm cache cannot bypass AP revocation','dns.example.com','/'+f['apToken']+'?dns='+f['queries']['block'],404)
elif a.phase=='revoked-session':
 check('warm session revocation immediate','admin.example.com','/api/admin/runtime',401,both)
print(json.dumps({'phase':a.phase,'checks':out,'pass':True},indent=2))
