"""Rebuild all long-history results and route diagnostics from the saved, ordered logs. Python >=3.11."""
import sys,itertools,hashlib
from short import *
from pathlib import Path
assert __debug__
root=Path(sys.argv[2]) if len(sys.argv)>2 else Path('evidence')
D=load('design_long.json')
ix={c['id']:c for c in D['cases']}
methods=D['methods']; T=range(1,D['rounds']+1); V=range(33); H=D['prefixes']
F,L,Hyb,R,P=map(methods.index,['Freeze','Lock','Hybrid-FL','Freeze-Replace','FULL-PURE'])
frame=table('summary/frame.csv')
weights=Counter(int(r['stratum']) for r in frame)
assert len(frame)==83 and len(set(r['identity']for r in frame))==43
assert len({c['identity'] for c in ix.values()})==6
assert all(c['month']==r['month'] and c['identity']==r['identity'] and c['code']==r['code'] for r in frame if r['selected']=='1'for c in [ix[int(r['case'])]])
raw=list(map(json.loads,(root/'raw.jsonl').read_bytes().splitlines()))
seq=load(root/'plan.json')
assert len(seq)==len(ix)*3 and {(r['rep'],r['id'])for r in seq}==set(itertools.product(T,ix))
# Recompute execution order and compare timing boundaries.
sha=lambda v:hashlib.sha256(v.encode()).digest()
for t in T:
 assert [p['id'] for p in seq if p['rep']==t]==sorted(ix,key=lambda i:sha(f'ACL-stable-long-32-{t}-{i}'))
phases='input_ms export_ms parse_ms commit_ms sign_ms prep_ms witness_ms prover_wall_ms encode_ms tcp_ms decode_ms verify_ms'.split()
costs=defaultdict(list)
idx=0;cfg={};tot={};rows={};chains=[];allsteps=[]
checked={(int(r['run']),int(r['step'])):r for r in table('summary/layout_paths.csv') if r['mode']=='stable'}
assert len(checked)==7946
census=[]
for n in H:
 for m in ['2024-01','2025-01','2026-01','all']:
  fr=[r for r in frame if m=='all' or r['month']==m];g=Counter(''.join(r['code'][:n] for r in fr))
  for r in fr:
   for v,x in enumerate(r['code'][:n],1):
    rec=checked[int(r['case']),v]
    assert x==code(rec['freeze'],rec['lock'])
    assert rec['replace']==rec['freeze']
    assert rec['hybrid']==('freeze' if x=='L' else rec['lock'])
  census.append(dict(month=m,updates=n,segments=len(fr),identities=len({r['identity']for r in fr}),changes=n*len(fr),common_light=g['L'],avoided=g['A'],common_full=g['F'],pure_full=n*len(fr),freeze_full=g['A']+g['F'],replace_full=g['A']+g['F'],lock_full=g['F'],hybrid_full=g['F']))
save('long_census',census)
for plan in seq:
 i,t=plan['id'],plan['rep'];c=ix[i];s=c['stratum']
 rot=(s-1+2*(t-1))%5
 assert plan['order']==[(rot+(-1 if t==2 else 1)*a)%5 for a in range(5)]
 for pos,j in enumerate(plan['order'],1):
  running=0
  for v in V:
   r=raw[idx];idx+=1
   assert (i,t,j,pos,v,methods[j],'stable',c['tag'])==tuple(r[k] for k in ['case','trial','order','position','ver','method','mode','group'])
   assert cfg.setdefault((i,v),r['cfg'])==r['cfg'] and r['predecessor']==(cfg[i,v-1] if v else '')
   if v:
    h=checked[i,v]
    assert int(h['edits'])==r['changed'] and int(h['event'])==c['events'][v-1]
    assert r['type']==['pure',h['freeze'],h['replace'],h['lock'],h['hybrid']][j]
   else:assert r['changed']==0 and r['type']==('ckpt' if j in [L,Hyb] else 'pure')
   assert r['constraints']==dict(pure=86800,ckpt=103848,freeze=30148,lock=31120,replace=66100)[r['type']]
   assert abs(sum(r[k] for k in phases)-r['total_ms'])<.00001
   assert all(math.isfinite(r[k])and r[k]>=0 for k in phases) and r['proof_ms']>0
   costs[r['type']].append(r);running+=r['total_ms'];tot[i,t,j,v]=running;rows[i,t,j,v]=r
   allsteps.append(dict(stratum=s,case=i,month=c['month'],trial=t,position=pos,method=methods[j],version=v,route=r['type'],opportunity=c['code'][v-1] if v else 'I',edits=r['changed'],reason=r['reason'],step_ms=r['total_ms'],cumulative_ms=running))
  chains.append(dict(stratum=s,case=i,trial=t,position=pos,method=methods[j],initial_ms=tot[i,t,j,0],updates_ms=running-tot[i,t,j,0],total_ms=running))
assert idx==len(raw)==2970 and len(cfg)==198 and len(chains)==90
save('long_steps',allsteps);save('long_chains',chains)
save('long_phase_medians',[dict(circuit=k,n=len(v),**{z:med(r[z] for r in v)for z in phases+['total_ms','proof_ms','r1cs_ms','bytes']})for k,v in sorted(costs.items())])
comp=[];paired=[];cal=defaultdict(list);prefix=[];meta=[]
def delta(i,v,a,b):return [tot[i,t,a,v]-tot[i,t,b,v] for t in T]
for i,c in ix.items():
 s=c['stratum'];base=dict(stratum=s,month=c['month'],case=i,identity=c['identity'],segments=weights[s])
 if c['month']=='2024-01':
  for v,k in enumerate('I'+c['code']):
   for t in T:cal[k].append(rows[i,t,F,v]['total_ms']-rows[i,t,L,v]['total_ms'])
 for v in V:
  seq=c['code'][:v];h=dict(**base,updates=v,common_light=seq.count('L'),avoided=seq.count('A'),common_full=seq.count('F'))
  vals=[med(tot[i,t,j,v]for t in T) for j in range(5)]
  lead=methods[vals.index(min(vals))]
  r=dict(**h,**dict(zip(methods,vals)),lowest_median=lead)
  for a,b,label in [(F,L,'F_L'),(F,Hyb,'F_H'),(L,Hyb,'L_H'),(F,R,'F_R'),(P,L,'P_L'),(P,Hyb,'P_H')]:
   d=delta(i,v,a,b);pcts=[100*dv/tot[i,t,a,v] for t,dv in zip(T,d)]
   r[label+'_ms']=med(d);r[label+'_pct']=med(pcts);r[label+'_wins']=sum(z>0 for z in d)
   paired.append(dict(**h,first=methods[a],second=methods[b],trial1_ms=d[0],trial2_ms=d[1],trial3_ms=d[2],median_ms=med(d),min_ms=min(d),max_ms=max(d),median_pct=med(pcts),second_faster=sum(z>0 for z in d)))
  comp.append(r)
  if v in H: prefix.append(r)
  if v==32:meta.append(r)
save('long_curves',comp);save('long_prefixes',prefix);save('long_pairs',paired);save('long_final',meta)
rates=fit(cal)
save('long_calibration',[dict(step=k,paired_steps=len(cal[k]),median_ms=rates[k])for k in 'ILAF'])
checks=[];results=[]
for r in prefix:
 if r['month']=='2024-01':continue
 c=ix[r['case']];n=r['updates']
 x=dict(stratum=r['stratum'],month=c['month'],case=c['id'],updates=n,code=c['code'][:n],**test(rates,c['code'][:n],r['F_L_ms']))
 checks.append(x)
for m in ['2025-01','2026-01','both']:
 g=[x for x in checks if m=='both' or x['month']==m]
 results.append(dict(month=m,**metrics(g)))
save('long_predictions',checks);save('long_performance',results)
print('Verified timings',len(raw),'circuit counts',{k:len(v)for k,v in costs.items()})
print('Jan 2024 calibration',rates)
for x in meta:
 print(x['stratum'],*[round(x[k]/1000,3)for k in methods],x['lowest_median'],'F-L, L-H (ms)',round(x['F_L_ms'],1),round(x['L_H_ms'],1))
for x in results:report(x)
