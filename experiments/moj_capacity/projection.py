"""Check original protocol values against the proxy used by the replay signer."""
import os,sys,json,subprocess,dataclasses,csv
from pathlib import Path
from functools import lru_cache
r=Path(os.environ['ZKREPO'])
sys.path.insert(0,str(r/'moj_pilot'))
import run_stageA_moj_audit as parser
import models
data=json.loads(Path('data/cases.json').read_text(encoding='utf8'))
fixed=json.loads((Path(os.environ['MOJ_WORK'])/'data/tables.json').read_text(encoding='utf-8-sig'))
@lru_cache(None)
def file_at(ref):
 p=subprocess.run(['git','-C',os.environ['MOJ'],'show',ref],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if p.returncode:
  assert ref.endswith('.tf') and (b'does not exist' in p.stderr or b'exists on disk, but not in' in p.stderr),p.stderr
  return ''
 return p.stdout.decode('utf-8')
parser.git=lambda cmd,ref:file_at(ref)
@lru_cache(None)
def parse(h,env):
 cfg=json.loads(file_at(h+':environments-networks/'+env+'.json'))
 assert not cfg['options']['additional_cidrs'] and not cfg['options']['additional_vpcs']
 cidr=cfg['cidr']['subnet_sets']['general']['cidr']
 status,err,tab,_=parser.evaluate_commit_for_vpc(h,env,cidr,[],[],{env:cidr})
 assert status=='ok',(h,env,status,err)
 return tab,cidr
out=[]
def check(phase,name,h,expected):
 env,sub,d=name.split('/')
 tab,cidr=parse(h,env)
 native=[];proxy=[];actual=[]
 for _,row in tab[sub,d]:
  cat,z=parser.normalize_rule_to_5d(row,cidr,d)
  assert isinstance(z,models.Rule)
  box=list(dataclasses.astuple(z.box))
  actual.append([z.prio,z.action,box])
  if z.action=='ALLOW':
   if str(row['protocol']).lower() in {'-1','all'}:native.append(z.prio)
   if box[-1]==3:proxy.append(z.prio)
 assert sorted(native)==sorted(proxy)
 assert sorted(actual)==sorted(expected),(name,h)
 out.append([phase,name,h,len(native),len(proxy),' '.join(map(str,sorted(native)))])
for name,rows in fixed['tables'].items():check('inventory',name,fixed['source'],rows)
for c in data['cases'][:4]:
 for h,(_,rows) in zip(c['commits'],c['stages']):
  check('history',c['table'],h,[[r['prio'],r['action'],r['box']] for r in rows if r['action']!='DUMMY'])
assert len(out)==167 and all(r[3]==5 for r in out[-15:])
with open('results/projection.csv','w',encoding='utf-8',newline='')as f:
 w=csv.writer(f);w.writerow(['sample','scope','commit','raw_all_protocol_allow_count','projected_double_bit_count','rule_numbers']);w.writerows(out)
print('Checked 152 pinned inbound tables and 15 historical snapshots against Terraform. All protocol counts matched.')
