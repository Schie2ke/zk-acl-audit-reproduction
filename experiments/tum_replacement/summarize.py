"""Recompute paired table entries from the on-disk measurements, no imputation."""
from pathlib import Path
import json,csv,hashlib,collections,statistics,sys,io
def get(p):return json.loads(Path(p).read_bytes())
def save(name,rows):
 b=io.StringIO(newline='')
 w=csv.DictWriter(b,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 path=Path(name+'.csv')
 if '--write' in sys.argv:path.write_bytes(b.getvalue().encode())
 else:assert path.read_bytes()==b.getvalue().encode(),name
def med(v):return statistics.median(v)
def table(xs):return '/'.join(f'{x:.3f}' for x in xs)
assert __debug__
if Path('manifest.csv').exists():
 for row in csv.DictReader(open('manifest.csv',encoding='utf8')):
  p=Path(row['file'])
  assert p.resolve().is_relative_to(Path.cwd()) and hashlib.sha256(p.read_bytes()).hexdigest()==row['sha256'],p
bench=[];batch=[];inherit=[];circuit=[];times=[];schedules=[];identities=set();allKeys=set();flips=0
for n,size in ((256,244),(1024,753)):
 meta=get(f'plan_{n}.json')
 checks=get(f'checks_{n}.json')
 assert checks['unique']==181 and checks['checked_routes']==264
 assert checks['signature_rejections']==181 and checks['hybrid_retained']==18
 assert len(checks['negativeControls'])==4 and all(not t['valid'] and t['retained'] for t in checks['negativeControls'])
 for k,h in checks['vk_hashes'].items():
  assert h not in allKeys and hashlib.sha256(Path(f'proofs/{k}_{n}/vk.json').read_bytes()).hexdigest()==h
  allKeys.add(h)
 states={q['id']:q for q in meta['log']}
 data={}
 for p in sorted(Path('proofs').glob(f'*_{n}/step*.json')):
  q=get(p);i,k,t=q['id'],q['k'],q['trial']
  h=hashlib.sha256(json.dumps(q['proof'],sort_keys=True).encode()).hexdigest()
  assert h not in identities
  identities.add(h)
  assert q['digest']==states[i]['digests'][k] and q['N']==n
  assert (i,k,t) not in data and q['crypto_ms']==q['witness_ms']+q['prove_ms']+q['verify_ms']
  assert q['prove_ms']>=q['r1cs_ms']>0 and q['verify_ms']>0 and q['witness_ms']>0
  assert q['constraints']==get(p.parent/'meta.json')['constraints']
  assert q['phase']==('warmup' if t==0 else 'init' if i[1]=='0' else 'update')
  data[i,k,t]=q
  times.append({key:q[key] for key in ('N','id','k','trial','phase','order','constraints','witness_ms','r1cs_ms','prove_ms','verify_ms','crypto_ms','digest','time')})
 assert sum(len(q['publicSignals']) for q in data.values())==checks['flips']
 flips+=checks['flips']
 assert len(data)==181
 assert sum(len(q['digests']) for q in states.values())==58
 for i,q in states.items():
  for k in q['digests']:
   for t in (1,2,3):assert (i,k,t) in data
 def samples(id,k):return [data[id,k,t]['crypto_ms']/1000 for t in (1,2,3)]
 def totals(seq,method):
  return [sum(data[id,states[id]['routes'][method],t]['crypto_ms']/1000 for id in seq) for t in (1,2,3)]
 for arm in 'UE':
  seq=[arm+str(i) for i in range(10)]
  for method in ('Freeze','Replace','Lock','Hybrid'):
   route=[states[x]['routes'][method] for x in seq[1:]]
   counts=[sum(z in keys for z in route) for keys in [('freeze','lock'),('fc','lc'),('replace',),('pure','ckpt')]]
   assert sum(counts)==9
   us,ts=totals(seq[1:],method),totals(seq,method)
   bench.append(dict(rules=size,arm=arm,method=method,light=counts[0],cert=counts[1],replace=counts[2],full=counts[3],updates_s=med(us),total_s=med(ts),updates_runs_s=table(us),total_runs_s=table(ts)))
   singles=totals(seq[4:8],method);together=totals([arm+'B'],method)
   assert len(set(route[3:7]))==1 and route[3]==states[arm+'B']['routes'][method]
   batch.append(dict(rules=size,arm=arm,method=method,route=route[3],four_s=med(singles),batch_s=med(together),paired_ratio=med([a/b for a,b in zip(singles,together)]),four_runs_s=table(singles),batch_runs_s=table(together)))
   for i,(u,y) in enumerate(zip(us,ts),1):
    schedules.append(dict(rules=size,arm=arm,method=method,trial=i,updates_s=u,total_s=y))
  for method,k,l in [('Freeze','freeze','fc'),('Lock','lock','lc')]:
   a,b=[[sum(row) for row in zip(samples(arm+'1',p),samples(arm+'2',p))]for p in (k,l)]
   inherit.append(dict(rules=size,arm=arm,method=method,light_s=med(a),cert_s=med(b),paired_ratio=med([y/x for x,y in zip(a,b)]),light_runs_s=table(a),cert_runs_s=table(b)))
 for k,i in [('pure','U0'),('ckpt','U0'),('freeze','U1'),('lock','E4'),('fc','U1'),('lc','U1'),('replace','E4')]:
  m=get(f'proofs/{k}_{n}/meta.json')
  c=dict(N=n,k=k,state=i,constraints=m['constraints'],domain=2**m['power'])
  for f in ('witness_ms','prove_ms','verify_ms','crypto_ms'):c[f]=med([data[i,k,t][f] for t in (1,2,3)])
  circuit.append(c)
assert len(identities)==len(times)==362 and len(allKeys)==14
print(collections.Counter(q['phase'] for q in times),'negative signal checks',flips)
for path,rows in [('table5',bench),('tableS4',batch),('tableS5',inherit),('tableS6',circuit),('trials',times),('schedules',schedules)]:save(path,rows)
paired=[]
for size in (244,753):
 for arm in ('U','E'):
  for base,comparison in [('Freeze','Lock'),('Lock','Replace'),('Freeze','Hybrid'),('Lock','Hybrid')]:
   def vector(mode):return [d['total_s']for d in schedules if d['rules']==size and d['arm']==arm and d['method']==mode]
   a,b=vector(base),vector(comparison)
   assert len(a)==len(b)==3
   ratios=[x/y for x,y in zip(a,b)]
   paired.append(dict(rules=size,arm=arm,numerator=base,denominator=comparison,ratio1=ratios[0],ratio2=ratios[1],ratio3=ratios[2],median_paired_ratio=med(ratios),paired_seconds_saved=med([x-y for x,y in zip(a,b)])))
save('comparisons',paired)
print('Tables checked.')

