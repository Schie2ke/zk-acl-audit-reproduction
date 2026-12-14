"""Reconstruct each variant independently, then check full policy semantics."""
from pathlib import Path
import sys, json, hashlib, csv, copy, itertools
from ipaddress import IPv4Address
from dataclasses import asdict
assert __debug__
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
from models import Rule,Policy,Box5D,Packet
from exact_oracle import eval_packet, exact_safe_box_subtract
def load(p):return json.loads(Path(p).read_bytes())
case=load('case.json')
p=case['boxes'][0]
policy=Policy('two-adjacent-hosts',(Box5D(*p),))
d={'action':'DUMMY','prio':0,'box':[1,0,1,0,1,0,1,0,0]}
rr=case['rules']+[d]*(1024-753)
def line(r):
 return Rule(r['prio'],r['action'],Box5D(*r['box']))
def full(rules):return [line(r)for r in rules]
def canon(rules):
 return hashlib.sha256(json.dumps([[r['prio'],r['action'],*r['box']] for r in rules],separators=(',',':')).encode()).hexdigest()
def change(id,base,j,field=None,v=None,other=None):
 r=copy.deepcopy(states[base])
 if field=='sp':r[j]['box'][4]=v
 elif field=='prio':r[j]['prio']=v
 else:r[j]=copy.deepcopy(v or d)
 if other!=None:r[other]=d
 states[id]=r
states={'V0':rr}
for v,s in enumerate([1024,2048,512,4096],1):
 change(f'V{v}',f'V{v-1}',735,'sp',s)
change('V5','V4',753,v=dict(rr[709],prio=735))
change('V6','V5',735,'sp',8192)
change('V7','V6',753)
change('B7','V6',709)
addr=int(IPv4Address('192.0.2.37'))
change('V8','V7',753,v=dict(rr[735],box=[addr,addr]+rr[735]['box'][2:],prio=754))
change('V9','V8',753,'sp',1024)
change('N1','V0',709)
change('N2','V0',733)
change('N3','V0',709,other=733)
change('N4','V0',709,'sp',1024)
change('N5','V0',709,'prio',755)
plan=load('plan.json')
logs={r['id']:r for r in plan['log']+plan['no']}
assert set(logs)==set(states)
rows=[]
for label,rules in states.items():
 rec=logs[label];rs=full(rules)
 ok,pkt=exact_safe_box_subtract(rs,policy)
 assert ok== (label[0]!='N'),label
 changes=[i for i in range(1024)if rules[i]!=states[rec.get('pred') or 'V0'][i]]
 assert len(changes)==(0 if label=='V0' else 2 if label=='N3' else 1)
 risk=[i for i,r in enumerate(rs) if r.action=='ALLOW' and not r.box.intersect(policy.forbidden_boxes[0]).is_empty()]
 if ok:
  assert rec['risks']==len(risk)
  locks=rec['locks']
  for i in risk:
   r=rs[i]
   x=r.box.intersect(policy.forbidden_boxes[0])
   assert x.dst_l+1==x.dst_u
   for dst in (x.dst_l,x.dst_u):
    y=Box5D(x.src_l,x.src_u,dst,dst,x.sp_l,x.sp_u,x.dp_l,x.dp_u,x.proto_mask)
    eligible=[j for j in locks if rs[j].action=='DENY' and (rs[j].prio,j)<(r.prio,i) and y.intersect(rs[j].box)==y]
    assert len(eligible)==1,(i,dst,eligible)
   assert not any(q.action=='DENY' and (q.prio,j)<(r.prio,i) and q.box.intersect(x)==x for j,q in enumerate(rs))
  if 'lc' in rec['digests']:
   assert rec['cites']['lc']==rec['cites']['fc']==[709,733]
 else:
  assert pkt is not None and eval_packet(rs,pkt)=='ALLOW'
  assert eval_packet(full(rr),pkt)=='DENY' and policy.forbidden_boxes[0].contains_packet(pkt)
  assert rec['fails']['pure']==rec['fails']['ckpt']=='NO_CERT_AT_DEPTH_B'
  assert len(rec['fails'])==7
 rows.append(dict(id=label,rule_hash=canon(rules),active=sum(q.action!='DUMMY' for q in rs),edits=len(changes),safe=ok,risks=len(risk),violating_packet_found=int(pkt is not None)))
# Probes outside the prohibited destinations demonstrate a decision change.
out=int(IPv4Address('192.0.2.1'))
tests=[]
for label in ['V1','V2','V3','V4','V6','V8','V9']:
 rec=logs[label];slot=rec['slot']
 after=states[label];before=states[rec['pred']]
 b=after[slot]['box'];src=b[0];bound=b[4]
 for sp in ([1] if label=='V8' else [bound-1,bound,2047] if label=='V3' else [bound-1,bound]):
  for i,dst in enumerate([out,p[2],p[3]]):
   x=Packet(src,dst,sp,53,2)
   a,z=eval_packet(full(before),x),eval_packet(full(after),x)
   if i:assert a==z=='DENY'
   tests.append(dict(id=label,sp=sp,destination=['outside','A','B'][i],before=a,after=z))
 assert any(r['id']==label and r['before']!=r['after'] for r in tests),label
for name,data in [('semantics.csv',rows),('boundaries.csv',tests)]:
 with open(name,'w',newline='',encoding='utf8')as f:
  w=csv.DictWriter(f,fieldnames=list(data[0]),lineterminator='\n');w.writeheader();w.writerows(data)
print(len(rows),'verified, including five counterexamples.',len(tests),'packet probes.')
