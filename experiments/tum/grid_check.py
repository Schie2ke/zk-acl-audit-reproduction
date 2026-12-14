"""Offline recheck of all host-service outcomes, using independent interval sweeps.
Only source IP varies after expanding the one/two destination addresses,
the protocol and the service. All source ports are wildcarded in this corpus.
"""
from collections import Counter,defaultdict
from pathlib import Path
import csv,json,hashlib
def read(path):return list(csv.DictReader(open(path,encoding='utf-8')))
def records(data):
 ix=defaultdict(list)
 for row in data:ix[row['table']].append(row)
 return ix
def domains(a,b,c,d):
 return a<=d and c<=b
def one(t,h,src0,src1,proto,dp):
 rules=[];splits={src0}
 for i,row in enumerate(t):
  a,b,c,d,sp,ep,lo,hi,m=row['box']
  assert sp==0 and ep==65535
  if c<=h<=d and proto&m and lo<=dp<=hi and domains(a,b,src0,src1):
   rules.append((a,b,row['action'],i))
   if src0<a<=src1:splits.add(a)
   if src0<=b<src1:splits.add(b+1)
 hit=False
 for src in splits:
  action=next((r for x,y,r,_ in rules if x<=src<=y),'DENY')
  if action=='ALLOW':hit=True;break
 return hit,{k for x,y,r,k in rules if r=='ALLOW'}
def run():
 ts=json.load(open('tables.json'))
 cfg={x['id']:x['sha256'] for x in read('inventory.csv')}
 data=read('grid/grid.csv');ix=records(data);ss=Counter();nb=0;cmp=0;seen={}
 for item in ts:
  t=item['rules'];tid=item['id']
  hs=sorted(set(r['box'][2] for r in t if r['box'][2]==r['box'][3]))
  if not hs:assert tid not in ix;continue
  nb+=1;lookup={(r['policy']):r for r in ix.pop(tid)}
  assert len(lookup)==sum(1+int(y+1 in hs) for y in hs)*16
  for tag,lo,hi in [('all',0,4294967295),('testnet',3221225984,3221226239)]:
   for proto,ports in [(1,[22,25,80,443,445,3389]),(2,[53,123])]:
    for dp in ports:
     byhost={h:one(t,h,lo,hi,proto,dp) for h in hs}
     for j,h in enumerate(hs):
      for width in [1,2]:
       if width==2 and h+1 not in byhost:continue
       k=f'{tag}_{j+1}_{width}_{proto}_{dp}'
       r=lookup.pop(k)
       bad,risks=byhost[h]
       if width==2:
        bad=bad or byhost[h+1][0];risks=risks|byhost[h+1][1]
       st='violating' if bad else 'safe_with_risk' if risks else 'no_risk'
       assert st==r['status'] and len(risks)==int(r['risk'])
       key=cfg[tid],lo,hi,h,width,proto,dp
       signature=r['pair'],r['status'],r['risk'],r['min_b']
       assert seen.setdefault(key,signature)==signature
       ss[st]+=1;cmp+=1
  assert not lookup
 assert not ix and cmp==len(data) and len(seen)==len(set(r['pair'] for r in data))
 out=dict(tables_with_host=nb,all_pairs=cmp,distinct=len(seen),mismatches=0,**ss)
 print(out);Path('grid/all_outcomes_checked.json').write_text(json.dumps(out,indent=2))
if __name__=='__main__':run()
