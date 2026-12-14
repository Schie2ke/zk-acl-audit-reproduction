"""Additional analyses of the archived, fixed-capacity MoJ replays. Run with ZKREPO set."""
from archived import *
from statistics import median,mean
from pathlib import Path
# Check that the SSH sensitivity analysis matches all eight originally specified boxes.
policy=json.loads((Path(os.environ['ZKREPO'])/'moj_pilot/preregistered_policy_original_recovered.json').read_text(encoding="utf-8-sig"))["policies"]["P_admin"]["boxes10"]
assert sorted(policy)==sorted([b[:6]+[port,port,1,0] for b in d['policy'] for port in [22,3389]])
def output(name,rows):
 with open(out/name,'w',newline='',encoding="utf-8") as f:
  w=csv.DictWriter(f,list(rows[0]));w.writeheader();w.writerows(rows)
# Preserve online slots. Allocate the lowest free slot in ascending rule number order.
mapping=[]
for i in range(1,5):
 c=cases[i]
 before={}; previous={}
 for v,(op,rows) in enumerate(c['stages']):
  live={x['prio']:x for x in rows if x['action']!='DUMMY'}
  # before maps slot to rule number.
  slots={s:k for s,k in before.items() if k in live}
  free=set(range(16))-slots.keys()
  for k in sorted(set(live)-set(slots.values())):
   s=min(free);free.remove(s);slots[s]=k
  curr={s:live[k] for s,k in slots.items()}
  fixed={s:x for s,x in enumerate(rows) if x['action']!='DUMMY'}
  assert sorted(curr.values(),key=lambda a:a['prio'])==sorted(fixed.values(),key=lambda a:a['prio'])
  online=sum(curr.get(s)!=previous.get(s) for s in range(16)) if v else 0
  saved=g[i,1,F][v]['changed']
  mapping.append(dict(case=i,version=v,scope=c['table'],commit=c['commits'][v],active=len(live),fixed_edits=saved,online_edits=online,projected_TCP_and_UDP_allows=sum(x["action"]=="ALLOW" and x["box"][8]==3 for x in rows),online_slots=str(slots),historical_slots=str({s:x["prio"] for s,x in fixed.items()})))
  before=slots; previous=curr
output("allocation.csv",mapping)
print('Slot check:',[(z['case'],z['version'],z['fixed_edits'],z['online_edits']) for z in mapping])
# Analyze release-only vs already anchored vs end-to-end costs.
by_case=[]
for i,c in cases.items():
 for m,n in [(F,L),(R,L),(L,H)]:
  for boundary in ('release','update','total'):
   a=diff(i,m,n,boundary)
   by_case.append(dict(case=i,scope=c['table'],comparison=m+' minus '+n,boundary=boundary,trial1=a[0],trial2=a[1],trial3=a[2],median=median(a),wins=sum(x>0 for x in a)))
output('archived_detail.csv',by_case)
# Exploratory holdout for the two-route cost model.
cleanup={c['table'] for c in cases.values() if c['tag']=='cleanup'}
fit=[i for i,c in cases.items() if c['tag']=='incident' and c['table'] not in cleanup]
test=[i for i in cases if i not in fit]
assert (len(fit),len(test))==(10,48)
assert len({cases[i]['table'] for i in test})==6
assert not {cases[i]['table'] for i in fit}.intersection(cases[i]['table'] for i in test)
diffs=[]
for i in fit:
 vals=[]
 for t in [1,2,3]:
  x=[u['total_ms']-v['total_ms'] for u,v in zip(g[i,t,F],g[i,t,L])]
  vals.append([x[0],mean(x[1:3]),x[3]])
 diffs.append(list(map(median,zip(*vals))))
a,b,c=map(median,zip(*diffs))
report=[]
for i in test:
 ca=cases[i]
 l,h={'history':(len(ca['stages'])-1,0),'incident':(2,1),'cleanup':((ca.get('count',0)+3)//4,ca.get('count',0)//ca.get('batch',1))}[ca['tag']]
 for t in [1,2,3]:
  assert [(x['type'],y['type'])for x,y in zip(g[i,t,F],g[i,t,L])]==[('pure','ckpt')]+[('freeze','lock')]*l+[('pure','lock')]*h
 est=a+b*l+c*h;obs=median(diff(i,F,L,'total'))
 report.append(dict(case=i,table=ca['table'],LL=l,FL=h,predicted=est,observed=obs,absolute_error=abs(est-obs),wrong_choice_loss=abs(obs) if est*obs<0 else 0,correct_direction=int(est*obs>0),different_from_rule=int((est>0)!=(h>0))))
output("holdout.csv",report)
print('coefficients',a,b,c,'MAE',mean(z['absolute_error'] for z in report),'same direction',sum(z['correct_direction'] for z in report),'different from rule',sum(z['different_from_rule'] for z in report),'wrong choices',[(z['case'],z['wrong_choice_loss'])for z in report if z['wrong_choice_loss']])
print('controls',[(i,sum(x['action']=='ALLOW' and x['box'][8]==3 for x in cases[i]['stages'][0][1])) for i in range(5,17)])
for obj in records:
 if obj['eligible'] in ('all',4) and obj['difference']==(R if obj['eligible']==4 else F)+' minus '+L: print(obj['batch'],obj['eligible'],[round(obj[k],1) for k in ('release','update','total')],obj['total_by_acl_and_level'])
