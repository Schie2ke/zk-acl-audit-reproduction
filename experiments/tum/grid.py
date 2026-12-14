"""Sensitivity panel. Use host literals without reading their action.
For each chain enumerate singleton targets and all pairs of numerically consecutive
/32 targets. There is no selection of accepted or rejected services.
"""
from extract import *
from collections import Counter,defaultdict
from bisect import bisect_left,bisect_right
import subprocess
sys.path.insert(0,sys.argv[1])
from models import Rule,Policy,Box5D
from exact_oracle import exact_safe_box_subtract
folder=Path('grid');folder.mkdir(exist_ok=True)
tables=json.load(open('tables.json'));rows=[];candidate=[]
for t in tables:
 hosts=sorted({r['box'][2] for r in t['rules'] if r['box'][2]==r['box'][3]})
 if not hosts:continue
 raw=[Rule(r['prio'],r['action'],Box5D(*r['box'])) for r in t['rules']]
 digest=sha(js(t['rules']).encode());sel=[]
 for pm,port in FIXED:
  per=defaultdict(list)
  for i,r in enumerate(raw):
   b=r.box
   if b.proto_mask&pm and b.dp_l<=port<=b.dp_u:
    for h in hosts[bisect_left(hosts,b.dst_l):bisect_right(hosts,b.dst_u)]:per[h].append(i)
  for kind,srange in [('all',[0,2**32-1]),('testnet',list(ip('192.0.2.0/24')))]:
   for a,h in enumerate(hosts):
    for width in [1,2]:
     if width==2 and (a+1>=len(hosts) or hosts[a+1]!=h+1):continue
     q=[*srange,h,h+width-1,0,65535,port,port,pm]
     key=f'{kind}_{a+1}_{width}_{pm}_{port}'
     pc=Policy(key,(Box5D(*q),));idx=per[h] if width==1 else sorted(set(per[h])|set(per[h+1]))
     matching=[raw[i] for i in idx if raw[i].box.src_l<=srange[1] and raw[i].box.src_u>=srange[0]]
     count=sum(r.action=='ALLOW' for r in matching)
     safe=exact_safe_box_subtract(matching,pc)[0]
     status='no_risk' if count==0 else 'safe_with_risk' if safe else 'violating'
     assert count or safe
     family=kind+'_'+str(width)
     if status=='safe_with_risk':sel.append(dict(id=key,family=family,boxes=[q]))
     rows.append(dict(table=t['id'],policy=key,family=family,pair=sha((digest+js(q)).encode()),status=status,risk=count,min_b=''))
 if sel:candidate.append(dict(id=t['id'],policies=sel,rules=t['rules']))
Path(folder/'candidates.json').write_text(js(candidate),encoding='utf-8')
if candidate:
 subprocess.run([sys.executable,'-B','cov/cover.py','--repo',sys.argv[1],'--input',str(folder/'candidates.json'),'--out',str(folder)],check=True)
 subprocess.run([sys.executable,'-B','cov/independent.py','--input',str(folder/'candidates.json'),'--out',str(folder)],check=True)
 matches={(r['table'],r['policy']):r for r in csv.DictReader(open(folder/'cases.csv'))}
 for r in rows:
  if r['status']=='safe_with_risk':
   v=matches.pop((r['table'],r['policy']))
   assert v['status']==r['status'] and int(v['risk'])==r['risk']
   r['min_b']=v['min_success_b']
 assert not matches
writecsv(folder/'grid.csv',rows)
summary=[]
for panel in ['all_1','all_2','testnet_1','testnet_2','all_panels']:
 sel=[r for r in rows if panel in [r['family'],'all_panels']]
 for label,data in [('raw',sel),('unique',list({r['pair']:r for r in sel}.values()))]:
  ct=Counter(r['status'] for r in data)
  sub=[r for r in data if r['status']=='safe_with_risk']
  summary.append(dict(panel=panel,counting=label,total=len(data),violating=ct['violating'],no_risk=ct['no_risk'],eligible=len(sub),
       b0=sum(r['min_b']=='0' for r in sub),b1=sum(r['min_b'] in ('0','1') for r in sub),b2=sum(r['min_b'] in ('0','1','2') for r in sub),b3=sum(r['min_b'] in ('0','1','2','3') for r in sub),
       source_chains=len({r['table'].split('_',1)[-1] for r in sub})))
writecsv(folder/'grid_summary.csv',summary)
print(*summary[-2:],sep='\n')
