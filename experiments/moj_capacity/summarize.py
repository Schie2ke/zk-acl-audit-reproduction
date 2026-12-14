"""Regenerate paired capacity summaries from evidence/raw.jsonl, with no dependencies."""
from pathlib import Path
import collections, json, csv, statistics as st
def export(file,rows):
 Path("results").mkdir(exist_ok=True)
 with open('results/'+file,'w',encoding='utf-8',newline='') as f:
  w=csv.DictWriter(f,list(rows[0]));w.writeheader();w.writerows(rows)
cases={c['id']:c for c in json.loads(Path('data/cases.json').read_text(encoding='utf-8-sig'))['cases'] if c.get('count')==4 and c['late'] in [0,4]}
rows=list(map(json.loads,Path('evidence/raw.jsonl').read_text().splitlines()))
assert len(rows)==1840 and len(cases)==12
trials=range(1,11)
assert collections.Counter(r['trial'] for r in rows)=={t:184 for t in trials}
R,L='Freeze-Replace','Lock'
seq=collections.defaultdict(list)
for r in rows:
 assert r['method'] in (R,L) and r['case'] in cases
 seq[r['case'],r['cap'],r['trial'],r['method']].append(r)
 assert abs(sum(r[k+'_ms'] for k in 'export parse commit sign prep witness prover_wall encode tcp decode verify'.split())-r['total_ms'])<1e-5
assert len(seq)==400 and sorted(set(r['seq'] for r in rows))==list(range(1,401))
metrics={'removal':2,'updates':1,'total':0}
details=[];paired=[];summary=[];costs=[]
for i,c in cases.items():
 k=c['batch']
 for cap in sorted({k,4}):
  test=[]
  for trial in trials:
   pair=[seq[i,cap,trial,m] for m in (R,L)]
   assert abs(pair[0][0]['seq']-pair[1][0]['seq'])==1
   assert [x['cfg'] for x in pair[0]]==[x['cfg'] for x in pair[1]]==[x['cfg'] for x in seq[i,4,1,L]]
   for j,rs in enumerate(pair):
    assert [r['ver'] for r in rs]==list(range(len(c['stages'])))
    assert [r['changed'] for r in rs]==[0,4]+[k]*(4//k)
    assert [r['op'] for r in rs]==['init','block']+['release']*(4//k)
    assert all(a['cfg']==b['predecessor'] for a,b in zip(rs,rs[1:]))
    rt='lock' if j else ('pure' if not c['late'] else 'replace')
    rt+=str(cap) if cap<4 and rt!='pure' else ''
    assert [r['type'] for r in rs]==[['pure','ckpt'][j],['freeze','lock'][j]]+[rt]*(4//k)
   info=dict(case=i,scope=c['table'],eligible=c['late'],batch=k,capacity=cap)
   vals={}
   for label,start in metrics.items():
    f,l=[sum(r['total_ms'] for r in rs[start:]) for rs in pair]
    vals.update({label+'_R':f,label+'_L':l,label:f-l})
   test.append(vals)
   details.append(dict(**info,trial=trial,first=min(pair,key=lambda x:x[0]['seq'])[0]['method'],**vals))
  stats={m:st.median(q[m]for q in test)for m in test[0]}
  wins={m+'_L_wins':sum(q[m]>0 for q in test)for m in metrics}
  paired.append(dict(**info,**stats,**wins,minimum=min(q['total'] for q in test),maximum=max(q['total'] for q in test)))
for eligible in (0,4):
 for k,cap in ((1,4),(1,1),(2,4),(2,2),(4,4)):
  ab=[x for x in paired if (x['eligible'],x['batch'],x['capacity'])==(eligible,k,cap)]
  assert len(ab)==2 and ab[0]['scope'].startswith('laa-') and ab[1]['scope'].startswith('garden-')
  entry=dict(eligible=eligible,batch=k,capacity=cap,**{m:st.median(x[m]for x in ab) for m in metrics})
  for nm,x in zip("AB",ab):
   entry[nm]=x['total'];entry[nm+'_wins']=x['total_L_wins']
  summary.append(entry)
  print(eligible,k,cap,*[round(z,1) for z in list(entry.values())[3:]])
for typ in sorted(set(r['type'] for r in rows)):
 group=[r for r in rows if r['type']==typ and r['op']=='release']
 if not group:continue
 costs.append(dict(route=typ,n=len(group),constraints=group[0]['constraints'],**{k:st.median(r[k]for r in group) for k in ['witness_ms','proof_ms','r1cs_ms','prover_wall_ms','verify_ms','total_ms']}))
export('paired_trials.csv',details)
export('paired_acl.csv',paired)
export('paired_summary.csv',summary)
export('route_costs.csv',costs)
print('400 complete replays, 200 pairs, 1840 proof steps, 2 ACLs.')
