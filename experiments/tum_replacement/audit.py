"""Independent offline table audit. Read only recorded proofs, routing and profile headers."""
from pathlib import Path
import csv,json,math,statistics as stats,hashlib,collections,sys
assert __debug__
def load(path):return json.loads(Path(path).read_bytes())
def csvrows(name):return list(csv.DictReader(open(name+'.csv',encoding='utf8')))
def h(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def equal(a,b):assert abs(float(a)-float(b))<1.e-9,(a,b)
def med(v):return stats.median(v)
def sums(v):return [sum(t) for t in zip(*v)]
def ratio(a,b):return med([x/y for x,y in zip(a,b)])
def row(name,n,arm,method):
 r=[t for t in csvrows(name) if t['rules']==str(n) and t['arm']==arm and t['method']==method]
 assert len(r)==1
 return r[0]
profiles=load('profiles.json')
seen=set()
profilesChecked=0
for n,N in [(244,256),(753,1024)]:
 lines=load(f'plan_{N}.json')
 snap={x['id']:x for x in lines['log']}
 assert len(snap)==22 and len(lines['no'])==2
 sig=load(f'signed_inputs_{N}.json')
 stats2=load(f'checks_{N}.json')
 assert stats2['unique']==181 and stats2['flips']==1074 and stats2['checked_routes']==264
 assert stats2['hybrid_retained']==18 and stats2['stale_anchor_rejections']==sum(3*len([k for k in s['digests'] if k not in ('pure','ckpt')]) for s in lines['log'])+5
 assert sig['transitions']==88 and sig['forced_controls']==8
 assert sig['records']=={x['id']+'_'+k:hsh for x in lines['log'] for k,hsh in x['digests'].items()}
 sem={r['id']:r for r in csvrows(f'semantics_{N}')}
 assert len(sem)==24
 assert sum(r['safe']=='True'for r in sem.values())==22
 assert all(int(r['risks'])==(10 if N==256 else 9) for r in sem.values())
 v={}
 for k in ('pure','ckpt','freeze','lock','fc','lc','replace'):
  folder=Path('proofs')/f'{k}_{N}'
  mt=load(folder/'meta.json');vk=load(folder/'vk.json');pr=profiles[folder.name]
  assert h(folder/'vk.json')==stats2['vk_hashes'][k]
  assert all(int(q[-1])!=0 for q in vk['IC']) and len(vk['IC'])==pr['public']+1
  for key in ('name','constraints','public','wires','wasm_sha256'):assert pr[key]==mt[key]
  assert pr['domain']==2**mt['power'];profilesChecked+=1
  for p in folder.glob('step_*.json'):
   z=load(p);i=z['id'];t=z['trial']
   digest=hashlib.sha256(json.dumps(z['proof'],sort_keys=True).encode()).hexdigest()
   assert digest not in seen;seen.add(digest)
   assert (i,t,k) not in v and z['k']==k and z['N']==N
   assert snap[i]['digests'][k]==z['digest'] and z['constraints']==pr['constraints']
   assert len(z['publicSignals'])==pr['public'] and z['publicSignals'][0]==str(snap[i]['scopeId'])
   equal(z['crypto_ms'],z['witness_ms']+z['prove_ms']+z['verify_ms'])
   v[i,t,k]=z
  rec=[s for s in csvrows('tableS6') if s['k']==k and int(s['N'])==N]
  assert len(rec)==1
  s=rec[0]
  assert int(s['constraints'])==pr['constraints'] and int(s['domain'])==pr['domain']
  for f in ('witness_ms','prove_ms','verify_ms','crypto_ms'):equal(s[f],med(v[s['state'],t,k][f]for t in (1,2,3)))
 assert len(v)==181
 times=sorted(v.values(),key=lambda z:z['time'])
 assert [z['trial']for z in times]==[0]*7+[1]*58+[2]*58+[3]*58
 for t in (1,2,3):
  obs=[(z['id'],z['k']) for z in times if z['trial']==t]
  expected=[]
  for arm in ('UE' if t!=2 else 'EU'):
   for i in '0123456789B':
    ks=list(snap[arm+i]['digests'])
    for j in range(len(ks)):expected.append((arm+i,ks[(j+t-1)%len(ks)]))
  assert obs==expected
 for a in 'UE':
  assert sem[a+'7']['rule_hash']==sem[a+'B']['rule_hash']
  assert int(sem[a+'N']['violating_packet_found'])==1
  assert all(not snap[a+i]['projectedOK']for i in '45679B')
  assert all(snap[a+i]['projectedOK']for i in '1238')
  assert all(snap[a+i]['multi']==int(N==1024)for i in '123')
  assert snap[a+'9']['locks']==([249] if N==256 else [733,754])
  if a=='E':
   for i in '4567B':assert all(x==[None,248 if N==256 else 753] for x in snap[a+i]['replacement'])
   assert snap[a+'9']['replacement']==[[249 if N==256 else 754]]
  def samples(i,k):return [v[a+i,t,k]['crypto_ms']/1000 for t in (1,2,3)]
  for method in ('Freeze','Replace','Lock','Hybrid'):
   lock=method in ('Lock','Hybrid')
   l='lock' if method=='Lock' else 'freeze'
   c='lc' if lock else 'fc'
   r='replace' if method=='Replace' and a=='E' else 'lock' if lock else 'pure'
   full='ckpt' if lock else 'pure'
   slots=[full,l,l,c,r,r,r,r,l,full if lock else r,r]
   assert [snap[a+i]['routes'][method]for i in '0123456789B']==slots
   ss=[samples(i,k)for i,k in zip('0123456789B',slots)]
   q=row('table5',n,a,method)
   equal(q['updates_s'],med(sums(ss[1:10])));equal(q['total_s'],med(sums(ss[:10])))
   equal(q['full'],1 if lock else 0 if r=='replace' else 5)
   equal(q['light'],7 if lock else 3);equal(q['cert'],1);equal(q['replace'],5 if r=='replace' else 0)
   b=row('tableS4',n,a,method)
   equal(b['four_s'],med(sums(ss[4:8])));equal(b['batch_s'],med(ss[10]));equal(b['paired_ratio'],ratio(sums(ss[4:8]),ss[10]))
   if method in ('Lock','Freeze'):
    q=row('tableS5',n,a,method)
    sl=sums(ss[1:3]);sc=sums([samples(i,c) for i in '12'])
    equal(q['light_s'],med(sl));equal(q['cert_s'],med(sc));equal(q['paired_ratio'],ratio(sc,sl))
assert len(seen)==362 and profilesChecked==14
for c in csvrows('comparisons'):
 def costs(key):
  q=[x for x in csvrows('schedules') if x['rules']==c['rules'] and x['arm']==c['arm'] and x['method']==c[key]]
  assert [int(d['trial'])for d in q]==[1,2,3]
  return [float(d['total_s'])for d in q]
 a,b=costs('numerator'),costs('denominator')
 for trial,(x,y) in enumerate(zip(a,b),1):equal(c['ratio'+str(trial)],x/y)
 equal(c['median_paired_ratio'],ratio(a,b))
 equal(c['paired_seconds_saved'],med(x-y for x,y in zip(a,b)))
print('Independent reconstruction passed: all route labels, signed input digests, timing orders, 362 distinct proofs and Tables 5, S4, S5 and S6.')

