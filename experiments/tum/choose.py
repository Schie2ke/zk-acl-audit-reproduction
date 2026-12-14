"""Choose the largest nonempty chain in each size band of the last snapshot.
Fixed service tests for a documentation subnet, then a separate two-deny stress case.
"""
from extract import *
sys.path.insert(0,sys.argv[1])
from models import Rule,Policy,Box5D
from exact_oracle import exact_safe_box_subtract
import copy
tables=[x for x in json.load(open('tables.json')) if x['id'].startswith('S10_')]
out=[];meta=[]
def include(t,n,tag,boxes,kind,hosts=0,eligible=0):
 rr=t['rules'];test=copy.deepcopy(rr)
 i=next(i for i,r in enumerate(test) if r['action']=='ALLOW' and r['box'][4:6]==[0,65535])
 test[i]['box'][4]=1024
 for rset in [rr,test]:
  assert exact_safe_box_subtract([Rule(r['prio'],r['action'],Box5D(*r['box'])) for r in rset],Policy(tag,tuple(Box5D(*b) for b in boxes)))[0]
 risk=sum(r['action']=='ALLOW' and meet(r['box'],b)!=None for r in rr for b in boxes)
 assert risk<=28
 id=t['id']+'_'+tag
 out.append(dict(id=id,N=n,rules=rr,boxes=boxes))
 meta.append(dict(id=id,acl=t['id'],N=n,active=len(rr),kind=kind,hosts=hosts,eligible_hosts=eligible,risk=risk,edit_slot=i,policy=tag,active_boxes=len(boxes),case_hash=sha(js(out[-1]).encode())))
for n in (256,512,1024,2048):
 t=max((t for t in tables if n//2<len(t['rules'])<=n),key=lambda t:len(t['rules']))
 hosts=sorted({r['box'][2] for r in t['rules'] if r['box'][2]==r['box'][3]})
 def service(h):return [[*ip('192.0.2.0/24'),h,h,0,65535,port,port,1] for port in (445,3389)]
 eligible=[h for h in hosts if not any(meet(r['box'],b) for r in t['rules'] if r['action']=='ALLOW' for b in service(h))]
 include(t,n,'svc',service(eligible[0]),'service',len(hosts),len(eligible))
t=next(t for t in tables if t['chain']=='filter_109')
tag='hull-0047'
include(t,1024,tag,next(p['boxes'] for p in t['policies'] if p['id']==tag),'two_deny')
assert meta[-1]['risk']==9
t=next(t for t in tables if t['chain']=='filter_1010')
tag='deny-0009'
include(t,256,tag,next(p['boxes'] for p in t['policies'] if p['id']==tag),'one_deny')
assert meta[-1]['risk']==10
writecsv('selection.csv',meta)
Path('bench_cases.json').write_text(js(out),encoding='utf8')
print(*meta,sep='\n')
