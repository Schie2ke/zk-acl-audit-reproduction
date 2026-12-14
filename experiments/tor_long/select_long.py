"""Select one deterministic representative per month and full five-method path vector. No times used."""
from pathlib import Path
from collections import defaultdict,Counter
import hashlib,json,csv,sys
assert __debug__
def sha(x):return hashlib.sha256(x).hexdigest()
def put(p,x):Path(p).write_bytes((json.dumps(x,separators=(',',':'))+'\n').encode())
def rows(p):return list(csv.DictReader(open(p,encoding='utf-8-sig',newline='')))
def save(name,rs):
 with open(name,'w',encoding='utf8',newline='')as f:
  out=csv.DictWriter(f,fieldnames=list(rs[0]));out.writeheader();out.writerows(rs)
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path('private/runs.json')
assert sha(p.read_bytes())==json.load(open('data/input_check.json'))['population_sha256']
source=json.loads(p.read_bytes())
key=lambda r: (int(r['run']),int(r['step']))
check={key(r):r for r in rows('summary/runs.csv') if r['mode']=='stable'}
paths=defaultdict(list)
for r in rows('summary/layout_paths.csv'):
 if r['mode']=='stable':
  assert all(r[a]==check[key(r)][a] for a in ['event','edits','freeze','replace','lock','hybrid'])
  paths[int(r['run'])].append(r)
assert len(check)==sum(map(len,paths.values()))==7946
keys={('freeze','freeze','lock','freeze'):'L',('pure','pure','lock','lock'):'A',('pure','pure','ckpt','ckpt'):'F',('pure','replace','ckpt','ckpt'):'R'}
def letter(r):return keys[tuple(r[q] for q in ['freeze','replace','lock','hybrid'])]
strata=defaultdict(list)
for c in source['cases']:
 g=sorted(paths[c['id']],key=lambda r:int(r['step']))
 assert c['events']==[int(x['event']) for x in g]
 assert all(r['month']==c['month'] and r['group']==c['identity'] for r in g)
 if len(g)<32:continue
 s=''.join(map(letter,g[:32]))
 strata[(c['month'],s)].append(c)
assert len(strata)==6
def rank(c):return sha(('ACL-long-32-v1|'+c['tag']).encode())
cases=[]; frame=[]
for i,((m,s),cs) in enumerate(sorted(strata.items()),1):
 for j,c in enumerate(sorted(cs,key=rank),1):
  frame.append(dict(stratum=i,month=m,code=s,case=c['id'],identity=c['identity'],available_updates=len(c['events']),rank_hash=rank(c),selected=int(j==1)))
  if j==1:cases.append(dict(c,events=c['events'][:32],stages=c['stages'][:33],stratum=i,code=s))
assert len(frame)==83 and len({r['identity'] for r in frame})==43
save('summary/frame.csv',frame)
put('data/cases.json',dict(policy=source['policy'],cases=cases))
design=dict(description='Exploratory timing of the first 32 consecutive observed changes. All qualifying segments counted. One representative per January x ordered route profile. No population latency estimator.',months=['2024-01','2025-01','2026-01'],methods=['FULL-PURE','Freeze','Freeze-Replace','Lock','Hybrid-FL'],prefixes=[1,2,4,8,16,32],rounds=3,mode='stable',test_key=True,cases_sha256=sha(Path('data/cases.json').read_bytes()),primary='Within-round cumulative times from initialization, then median across the three rounds per chain. Paired differences are calculated before medians. No independent-prefix inference.',model='Freeze minus Lock. Separate medians for initialization, shared light, full-to-light and shared full paired step deltas in Jan 2024. Evaluate all six prefixes of Jan 2025 and Jan 2026 with known route counts. Compare choose Lock if at least one full proof is avoided. Report MAE, sign and regret. Identities may recur across months.',cases=[{k:v for k,v in c.items() if k!='stages'}for c in cases])
put('design_long.json',design)
for c in cases:print(c['stratum'],c['tag'],c['id'],c['code'])
print(design['cases_sha256'])
