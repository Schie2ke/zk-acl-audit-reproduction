"""Python 3.11+ archive checks and independent aggregation, using only standard library.
Cryptographic pairings are checked separately by Go and snarkjs as described in bench/.
"""
import csv,json,hashlib,statistics,sys,collections,math,io,subprocess
from pathlib import Path
def load(p):return json.loads(Path(p).read_text(encoding='utf8'))
def read(p):return list(csv.DictReader(open(p,encoding='utf8')))
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def encode(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def save(name,rows):
 out=io.StringIO(newline='')
 w=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator='\n')
 w.writeheader();w.writerows(rows);v=out.getvalue().encode()
 if '--build' in sys.argv:Path(name).write_bytes(v)
 else:assert Path(name).read_bytes()==v,name
def compute():
 if not __debug__:raise ValueError('Run without -O')
 if '--build' not in sys.argv:
  for row in read('manifest.csv'):
   name=Path(row['file'])
   if name.is_absolute() or '..' in name.parts:raise ValueError('invalid manifest')
   assert sha(name)==row['sha256'],str(name)
  print('File digests checked')
 src=load('cross/summary.json')
 assert sha('tables.json')==src['tables_sha256']==load('cov/results/summary.json')['metadata']['input_sha256']
 assert src['mismatches']==0 and src['chains']==198 and src['probes']==342821
 assert sha('grid/candidates.json')==load('grid/summary.json')['metadata']['input_sha256']
 assert load('grid/all_outcomes_checked.json')['all_pairs']==53328
 ts={t['id']:t for t in load('tables.json')}
 assert len(ts)==len(read('inventory.csv'))==198
 for r in read('inventory.csv'):
  t=ts[r['id']]
  assert hashlib.sha256(encode(t['rules']).encode()).hexdigest()==r['sha256']
  assert len(t['rules'])==int(r['n']) and int(r['raw'])==sum(int(r[k]) for k in ['new_ipv4','other_l4','nonterminal','default_call','unreachable_tail'])
 d=read('cov/results/unique.csv');x=read('grid/unique.csv')
 assert len(d)==2885 and len(x)==240
 for g,cnt in [([r for r in d if r['family']=='fixed'],(608,594,14,0,0)),([r for r in d if r['family']!='fixed'],(2277,1229,96,952,758)),(x,(240,0,0,240,160))]:
  e=[r for r in g if r['status']=='safe_with_risk']
  assert (len(g),sum(r['status']=='violating' for r in g),sum(r['status']=='no_risk' for r in g),len(e),sum(r['b0_verified']=='1' for r in e))==cnt
  assert all(r['b1_verified']==r['b2_verified']==r['b3_verified']=='1' and int(r['risk'])<=28 for r in e)
 assert all(r['status']=='safe_with_risk' and 'filter_109' in r['table'] for r in x)
 cfg=load('bench/plan.json')
 meta=read('selection.csv');guards=read('dispatch.csv')
 assert len(cfg)==len(meta)==len(guards)==6
 measured={};signatures=set();ph=collections.Counter()
 for root,kind in [('bench','paired'),('bench/static','static')]:
  paths=sorted(Path(root,'proofs').glob('*/step*.json'))
  assert len(paths)==(84 if kind=='paired' else 24)
  for p in paths:
   z=load(p)
   h=hashlib.sha256(encode(z['proof']).encode()).hexdigest()
   assert h not in signatures;signatures.add(h)
   c=next(v for v in cfg if v['id']==z['id'])
   key=z['k']+str(z['ver']);phase=z['phase'];ph[phase]+=1
   assert z['digest']==c['digests'][key]==sha('bench/inputs/'+c['tag']+'_'+key+'.json')
   assert z['publicSignals'][0]==str(c['scopeId']) and z['publicSignals'][-1]==c['policy']
   assert z['constraints']==load(p.parent/'meta.json')['constraints']
   assert abs(z['crypto_ms']-sum(z[j] for j in ['witness_ms','prove_ms','verify_ms']))<1e-6
   if kind=='static':
    assert key=='pure0' and z['trial'] in range(4)
    assert phase==('static' if z['trial'] else 'warmup')
    assert load(p.parent/'vk.json')==load(Path('bench/proofs')/p.parent.name/'vk.json')
   if phase in ['update','static']:
    uid=z['id'],phase,z['k'],z['trial']
    assert uid not in measured;measured[uid]=z
 assert ph==dict(init=12,warmup=24,update=54,static=18) and len(signatures)==108
 combined=[]; med=statistics.median
 for c,m,g,r in zip(cfg,meta,guards,load('bench_cases.json'),strict=True):
  i=c['id'];assert i==r['id']==m['id']==g['case']
  assert ts[m['acl']]['rules']==r['rules']
  assert int(g['tested'])==int(g['in_prefix']) and not c['edited_risk_after']
  assert int(m['risk'])==c['risks_before']==c['risks_after']
  assert hashlib.sha256(encode(r).encode()).hexdigest()==m['case_hash']
  row=dict(case=i,N=c['N'],lines=g['raw'],valid_ipv4=g['ipv4'],rules=c['active'],risk=c['risks_before'],locks=c['locks'])
  def metric(f,k,col='crypto_ms'):return [measured[i,f,k,j][col] for j in (1,2,3)]
  static=metric('static','pure')
  row.update(static_ms=med(static),static_min_ms=min(static),static_max_ms=max(static),static_proving_ms=med(metric('static','pure','prove_ms')),static_verification_ms=med(metric('static','pure','verify_ms')))
  full=metric('update','pure');fr=metric('update','freeze');lo=metric('update','lock')
  row.update(full_ms=med(full),freeze_ms=med(fr),lock_ms=med(lo),freeze_gain=med(a/b for a,b in zip(full,fr)),lock_gain=med(a/b for a,b in zip(full,lo)))
  paired=next(a for a in read('bench/summary.csv') if a['id']==i)
  for a,b in zip(['pure_ms','freeze_ms','lock_ms','pure_over_freeze','pure_over_lock'],['full_ms','freeze_ms','lock_ms','freeze_gain','lock_gain']):
   assert math.isclose(float(paired[a]),row[b])
  combined.append(row)
 save('performance.csv',combined)
 print('PASS',dict(ph),'unique proofs',len(signatures),'across',len(meta),'cases')
 print('Checks above cover hashes, measurement pairing and counts. Use both cryptographic checks in bench/ to verify proofs.')
if __name__=='__main__':compute()
