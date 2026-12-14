"""Reaggregate the original three-run cohort and check RDP/SSH overlap on normalized rules."""
from pathlib import Path as P
import json, hashlib, csv,os,statistics as st,itertools
from collections import Counter,defaultdict
base=P(os.environ['MOJ_WORK'])
def rd(f):return (base/f).read_text(encoding='utf-8-sig').strip()
out=P('results');out.mkdir(exist_ok=True)
for f,h in [('data/cases.json','f2fa12e50694a76e051fe76ae71998af1962dfefbfed413b5ad80d248f9ad592'),('evidence/raw.jsonl','855bcf82b92007cb0245db0555bb3e6f19b8ecdf3c9964104dd37ec5b968dbc6')]:
 assert hashlib.sha256(rd(f).encode()).hexdigest()==h
d=json.loads(rd('data/cases.json'));cases={x['id']:x for x in d['cases']};tabs=json.loads(rd('data/tables.json'))['tables']
assert len(tabs)==152 and len(cases)==58
def count(rows,port):
 return sum(1 for pr,action,box in rows if action=='ALLOW' and box[8]&1 and box[6]<=port<=box[7] for b in d['policy'] if max(b[0],box[0])<=min(b[1],box[1]))
def norm(rows):return [[x['prio'],x['action'],x['box']] for x in rows]
samp=[(k,tab)for k,tab in tabs.items()]+[(str(i)+'-'+str(j),norm(rows))for i in range(1,5) for j,(_,rows) in enumerate(cases[i]['stages'])]
with open(out/'scope.csv','w',newline='',encoding='utf8')as f:
 w=csv.writer(f);w.writerow(['sample','rdp_risk','ssh_risk','either_risk'])
 for name,rows in samp:w.writerow([name,count(rows,3389),count(rows,22),count(rows,3389)+count(rows,22)])
assert len(samp)==167 and all(count(rows,22)==0 for _,rows in samp)
assert Counter(count(rows,3389)for rows in tabs.values())==Counter({0:38,4:76,8:38})
assert all(count(rows,3389)==4 for _,rows in samp[152:])
R='Freeze-Replace';L='Lock';F='Freeze';H='Hybrid-FL'
g=defaultdict(list)
raw=list(map(json.loads,rd('evidence/raw.jsonl').splitlines()));assert len(raw)==2844
for v in raw:g[v['case'],v['trial'],v['method']].append(v)
for i,c in cases.items():
 for t in (1,2,3):
  for m in (F,R,L,H):
   records=g[i,t,m];assert [r['op'] for r in records]==[s[0] for s in c['stages']]
   assert [(r['cfg'],r['ver'])for r in records]==[(r['cfg'],r['ver'])for r in g[i,t,F]]
def time(i,t,m,metric):
 return sum(x['total_ms'] for x in g[i,t,m] if metric=='total' or (metric=='update' and x['op']!='init') or (metric=='release' and x['op']=='release'))
def diff(i,m,n,metric):return [time(i,t,m,metric)-time(i,t,n,metric)for t in (1,2,3)]
def summary(inc,m,n):
 ids=[i for i,c in cases.items()if inc(c)]
 a={}
 for metric in ('release','update','total'):
  values=[diff(i,m,n,metric) for i in ids];meds=list(map(st.median,values))
  a[metric]=st.median(meds);a[metric+'_pos']=sum(v>0 for s in values for v in s)
  a[metric+'_by_acl_and_level']='|'.join(f'{v:.5f}'for v in meds)
 a['case_ids']='|'.join(map(str,ids));return a
records=[]
for k in (1,2,4):
 for e in [-1,0,1,2,3,4]:
  for m in [R,F]:
   r=summary(lambda c:c.get('count')==4 and c['batch']==k and (e==-1 or c['late']==e),m,L)
   records.append(dict(batch=k,eligible=e if e!=-1 else 'all',difference=m+' minus '+L,**r))
records.append(dict(batch='temporary',eligible='affected',difference=F+' minus '+L,**summary(lambda c:c['tag']=='incident' and c['group']!='protected',F,L)))
with open(out/'archived.csv','w',encoding='utf8',newline='')as f:
 w=csv.DictWriter(f,records[0].keys());w.writeheader();w.writerows(records)
print('Checked 152 inbound tables, 15 archived snapshots and 2844 original timed steps.')
for r in records:
 if (r['eligible'] in ('all',4) and r['difference'].startswith(R)) or r['batch']=='temporary':print(r['batch'],r['eligible'],[round(r[x],1)for x in ['release','update','total']],r['total_pos'])
