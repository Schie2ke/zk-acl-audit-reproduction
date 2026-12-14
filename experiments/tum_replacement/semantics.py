"""Reconstruct each transition independently from the two normalized TUM tables."""
from pathlib import Path
import sys, json, hashlib, csv, copy
assert __debug__
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
from models import Rule,Policy,Box5D
from exact_oracle import eval_packet, exact_safe_box_subtract
def load(p):return json.loads(Path(p).read_bytes())
def canon(rr):return hashlib.sha256(json.dumps([[r['prio'],r['action'],*r['box']] for r in rr],separators=(',',':')).encode()).hexdigest()
def full(rr):return [Rule(q['prio'],q['action'],Box5D(*q['box'])) for q in rr]
dummy={'action':'DUMMY','prio':0,'box':[1,0,1,0,1,0,1,0,0]}
for N in (256,1024):
 small=N==256
 case=load('cases.json')[str(N)]
 plan=load(f'plan_{N}.json')
 p=case['boxes'][0]
 bx=[3221225984,3221226239,2208239593,2208239593,0,65535,11,11,3] if small else [2208239410,2208240671,2208240702,2208240702,0,65535,11,11,3]
 assert bx==plan['extra']
 pol=Policy('two probes',(Box5D(*p),Box5D(*bx)))
 allow,crit,copy_slot=(39,0,249) if small else (735,709,754)
 targets=[244,245,246,247] if small else [710,713,719,722]
 assert exact_safe_box_subtract(full(case['rules']),pol)[0]
 logs={z['id']:z for z in plan['log']+plan['no']}
 states={}
 rows=[]
 for arm in ('U','E'):
  rr=copy.deepcopy(case['rules'])
  if small:
   for q in rr:q['prio']+=1
   for i in (0,1):
    for proto in (1,2):
     lo=bx[0]+i*128
     rr.append(dict(prio=246+2*i+proto-1,action='DENY',box=[lo,lo+127,*bx[2:-1],proto]))
  if arm=='E':rr.append(dict(prio=245 if small else 710,action='DENY',box=bx))
  rr.extend([dummy]*(N-len(rr)))
  states[arm+'0']=rr
  for j in range(1,10):
   rr=copy.deepcopy(rr)
   if j==1:rr[allow]['box'][4]=1024
   if j==2:rr[allow]['prio']=250 if small else 755
   if j==3:rr[allow]['box'][4]=512
   if 4<=j<=7:rr[targets[j-4]]=dummy
   if j==8:rr[copy_slot]=dict(rr[crit],prio=({'U':3,'E':1} if small else {'U':735,'E':709})[arm])
   if j==9:rr[crit]=dummy
   states[arm+str(j)]=rr
  states[arm+'B']=copy.deepcopy(states[arm+'3'])
  for i in targets:states[arm+'B'][i]=dummy
  assert states[arm+'B']==states[arm+'7']
  states[arm+'N']=copy.deepcopy(states[arm+'7'])
  states[arm+'N'][crit]=dummy
 assert set(states)==set(logs)
 for label,rr in states.items():
  rec=logs[label];rs=full(rr)
  ok,pkt=exact_safe_box_subtract(rs,pol)
  assert ok==(label[1]!='N'),label
  diffs=[i for i in range(N) if rr[i]!=states[rec['pred'] or label][i]]
  assert len(diffs)==(0 if label[1]=='0' else 4 if label[1]=='B' else 1)
  risk=[i for i,r in enumerate(rs) if r.action=='ALLOW' and not r.box.intersect(pol.forbidden_boxes[0]).is_empty()]
  assert not any(r.action=='ALLOW' and not r.box.intersect(pol.forbidden_boxes[1]).is_empty() for r in rs)
  if ok:
   assert rec['risks']==len(risk) and diffs==rec['slots']
   locks=rec['locks']
   for i in risk:
    r=rs[i];x=r.box.intersect(pol.forbidden_boxes[0])
    assert x.dst_u-x.dst_l==int(not small)
    for dst in range(x.dst_l,x.dst_u+1):
     y=Box5D(x.src_l,x.src_u,dst,dst,x.sp_l,x.sp_u,x.dp_l,x.dp_u,x.proto_mask)
     assert any(rs[j].action=='DENY' and (rs[j].prio,j)<(r.prio,i) and y.intersect(rs[j].box)==y for j in locks)
    if not small:assert not any(q.action=='DENY' and (q.prio,j)<(r.prio,i) and q.box.intersect(x)==x for j,q in enumerate(rs))
  else:
   assert pkt is not None and eval_packet(rs,pkt)=='ALLOW'
   assert eval_packet(full(states[label[0]+'7']),pkt)=='DENY'
   assert pol.forbidden_boxes[0].contains_packet(pkt)
   assert len(rec['fails'])==7
  rows.append(dict(id=label,rule_hash=canon(rr),active=sum(q.action!='DUMMY' for q in rs),edits=len(diffs),safe=ok,risks=len(risk),violating_packet_found=int(pkt is not None)))
 with open(f'semantics_{N}.csv','w',newline='')as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print(N,len(rows),'states checked, violations',sum(z['violating_packet_found'] for z in rows))

