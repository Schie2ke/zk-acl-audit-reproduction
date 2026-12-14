"""Check active deny citations for the six selected cases using exact integer box volumes.
Use inclusion-exclusion over at most four nonempty leaf boxes, independently of the solver.
"""
import json,math,hashlib,itertools,sys,csv,io
from pathlib import Path
def check(t):
 if not t:raise ValueError('invalid witness geometry or evidence')
def meet(a,b):
 return tuple(z for i in (0,2,4,6) for z in (max(a[i],b[i]),min(a[i+1],b[i+1])))+(a[8]&b[8],a[9]&b[9])
def volume(a):
 return (a[8]+a[9])*math.prod(max(0,a[i+1]-a[i]+1) for i in (0,2,4,6))
def union(parts):
 count=0
 for size in range(1,len(parts)+1):
  for group in itertools.combinations(parts,size):
   b=group[0]
   for c in group[1:]:b=meet(b,c)
   count+=volume(b)*(-1)**(size-1)
 return count
def box(v):return tuple(map(int,v))
rows=[]
for c in json.loads(Path('plan.json').read_text(encoding='utf8')):
 for method in ('pure0','ckpt0','pure1'):
  data=Path('inputs',c['tag']+'_'+method+'.json').read_bytes()
  check(hashlib.sha256(data).hexdigest()==c['digests'][method]);x=json.loads(data)
  actions=list(map(int,x['rules_action']));rules=list(map(box,x['rules_box']));policy=list(map(box,x['policy_boxes']))
  check(len(actions)==c['N'] and sum(a!=0 for a in actions)==c['active'])
  order=[(int(p),i) for i,p in enumerate(x['rules_prio'])]
  risks=[(i,q,meet(r,p)) for i,r in enumerate(rules) if actions[i]==2 for q,p in enumerate(policy) if volume(meet(r,p))]
  check(len(risks)==(c['risks_after'] if method=='pure1' else c['risks_before']))
  cited=set()
  for j,(i,q,region) in enumerate(risks):
   check(i==int(x['pool_slot'][j]) and q==int(x['pool_q'][j]) and region==box(x['pool_box'][j]))
   slots=[int(k) for k,a in zip(x['cert_cite_slot'][j],x['cert_deny_action'][j],strict=True) if int(a)==1]
   check(0<len(slots)<=4)
   for k in slots:
    check(0<=k<len(rules) and actions[k]==1 and order[k]<order[i]);cited.add(k)
   area=volume(region)
   check(union([meet(region,rules[k]) for k in slots])==area)
   any_single=any(actions[k]==1 and order[k]<order[i] and volume(meet(region,rules[k]))==area for k in range(len(rules)))
   rows.append(dict(id=c['id'],method=method,risk_index=j,allow_slot=i,policy_index=q,active_leaves=len(slots),distinct_denies=len(set(slots)),
     cited_slots='|'.join(map(str,sorted(set(slots)))),any_prior_single_deny_sufficient=int(any_single),union_checked=1))
  if method=='ckpt0':check(cited=={j for j,a in enumerate(x['aux_locks']) if int(a)==1})
out=io.StringIO(newline='');w=csv.DictWriter(out,fieldnames=rows[0],lineterminator='\n');w.writeheader();w.writerows(rows)
p=Path('citations.csv');s=out.getvalue().encode('utf8')
if '--check' in sys.argv:check(p.read_bytes()==s)
else:p.write_bytes(s)
for method in ('pure0','ckpt0','pure1'):
 g=[r for r in rows if r['method']==method]
 print(method,len(g),'risk instances covered,',sum(r['any_prior_single_deny_sufficient']==0 for r in g),'with no single sufficient prior deny.')
