"""Recompute the paper statistics from every counted record. Requires Python 3.11+.
Run without --write to check the archived derived files. No proof pairing in this script."""
import sys,json,statistics as st,io,csv,hashlib,math
from pathlib import Path
assert __debug__
def get(path):return json.loads(Path(path).read_bytes())
def emit(name,data):
 if '--write' in sys.argv:
  Path(name).write_bytes(data)
 else:assert Path(name).read_bytes()==data,name
def dump(name,rows):
 o=io.StringIO(newline='')
 w=csv.DictWriter(o,fieldnames=list(dict.fromkeys(k for row in rows for k in row)),lineterminator='\n')
 w.writeheader(); w.writerows(rows)
 emit(name+'.csv',o.getvalue().encode())
def sha(b):return hashlib.sha256(b).hexdigest()
if '--write' not in sys.argv and Path('manifest.csv').exists():
 for r in csv.DictReader(Path('manifest.csv').open(encoding='utf8')):
  p=Path(r['file'])
  assert not p.is_absolute() and '..' not in p.parts and sha(p.read_bytes())==r['sha256'],str(p)
plan=get('plan.json'); steps={s['id']:s for s in plan['log']}
records={}; seen=set(); summary=[]; raw=[]; paths=[]; normalized={}
measures=['witness_ms','prove_ms','r1cs_ms','verify_ms','crypto_ms']
for p in sorted(Path('proofs').glob('*/step*.json')):
 x=get(p);k=x['k'];s=steps[x['id']];m=get(p.parent/'meta.json')
 assert x['N']==1024 and x['mode']==m['mode'] and x['constraints']==m['constraints']
 assert x['digest']==s['digests'][k]
 assert x['ver']==s['v']
 public=x['publicSignals']
 assert str(public[0])==str(plan['scopeId']) and public[-1]==plan['policy']
 assert public[2 if k in ['pure','ckpt'] else (5 if k in ['lock','lc'] else 4)]==s['snap']['cfg']
 assert x['crypto_ms']==x['witness_ms']+x['prove_ms']+x['verify_ms']
 assert 0<x['r1cs_ms']<=x['prove_ms']
 h=sha(json.dumps(x['proof'],separators=(',',':'),sort_keys=True).encode())
 assert h not in seen;seen.add(h)
 if x['phase']=='update':
  trial=x['trial'];assert trial in range(1,6)
  z=x['id'],k,trial
  assert z not in records; records[z]=x
  group=list(s['digests'])
  assert x['order']==(group.index(k)-trial+1)%len(group)+1
 elif x['phase']=='init':assert x['ver']==x['trial']==0
 else:assert x['phase']=='warmup' and x['trial']==0
 raw.append({q:x[q]for q in ['id','k','phase','trial','order','constraints',*measures,'digest','time']})
assert len(seen)==202 and len(records)==195
assert sum(x['phase']=='init' for x in raw)==2
assert sum(x['phase']=='warmup' for x in raw)==5
trials=range(1,6)
def vals(id,k,col='crypto_ms'):return [records[id,k,t][col] for t in trials]
def div(a,b):return [x/y for x,y in zip(a,b,strict=True)]
def total(rows):return [sum(col)for col in zip(*rows,strict=True)]
med=st.median
temps=['V'+str(i) for i in range(1,10)]
groups={'original_restrictions':['V1','V2','V4'],'all_restrictions':['V1','V2','V4','V6','V9'],
 'widen':['V3'],'insert_allow':['V8'],'backup_removal':['V7'],'locked_removal':['B7'],
 'backup_cycle':['V5','V6','V7'],'nine_updates':temps}
search={(r['id'],r['k']):r['median_ms'] for r in get('search.json')} if Path('search.json').exists() else {}
for id in temps+['B7']:
 s=steps[id]
 for k in s['digests']:
  x=records[id,k,1];a=vals(id,k)
  row=dict(id=id,operation=s['op'],risk=s['risks'],slot=s['slot'],circuit=k,constraints=x['constraints'],coverage_search_ms=search.get((id,k),''))
  row.update({col:med(vals(id,k,col)) for col in measures})
  row.update(min_ms=min(a),max_ms=max(a),paired_speedup=med(div(vals(id,'pure'),a)))
  summary.append(row)
  normalized[id+'_'+k]=row
  if search:assert ((id,k)in search)==(k not in ['freeze','lock'])
 for method,k in s['routes'].items():
  paths.append(dict(id=id,method=method,circuit=k,risks=s['risks'],locked_slots=' '.join(map(str,s['locks'])) if method in ('Hybrid','Lock') else '',projected_protection_pass=int(s['projectedOK']),crypto_ms=med(vals(id,k))))
dump('timings',raw);dump('per_step',summary);dump('paths',paths)
out={'step':normalized,'groups':{},'measured':len(records),'proofs':len(seen)};grows=[]
def save(tag,title,a,b):
 ratio=div(a,b)
 entry=dict(group=tag,comparison=title,left_ms=med(a),right_ms=med(b),speedup=med(ratio),least=min(ratio),most=max(ratio),wins=sum(l>r for l,r in zip(a,b)))
 grows.append(entry);out['groups'][tag][title]=entry
for tag,ids in groups.items():
 out['groups'][tag]={}
 times={m:total([vals(id,steps[id]['routes'][m]) for id in ids])for m in ['Full','Freeze','Replace','Lock','Hybrid']}
 for m in ['Freeze','Replace','Lock','Hybrid']:save(tag,'Full/'+m,times['Full'],times[m])
 for a,b in [('Freeze','Lock'),('Replace','Lock'),('Lock','Hybrid'),('Replace','Hybrid')]:
  save(tag,a+'/'+b,times[a],times[b])
 if tag.endswith('restrictions'):
  for a,b in [('fc','freeze'),('lc','lock')]:
   cert=total([vals(i,a)for i in ids]);light=total([vals(i,b)for i in ids])
   save(tag,a+'/'+b,cert,light)
   out['groups'][tag][a+'/'+b]['step_wins']=sum(x>y for i in ids for x,y in zip(vals(i,a),vals(i,b)))
dump('comparisons',grows)
emit('results.json',(json.dumps(out,ensure_ascii=False,indent=2)+'\n').encode())
print('PASS',len(seen),'distinct proofs,',len(records),'timed records,',len(summary),'step/circuit combinations')
for r in grows:
 if (r['group']=='nine_updates' and r['comparison'].startswith('Full/')) or (r['group']=='original_restrictions' and r['comparison']in ['fc/freeze','lc/lock']):
  print(r['group'],r['comparison'],*(round(r[x],4) for x in ['left_ms','right_ms','speedup']))
