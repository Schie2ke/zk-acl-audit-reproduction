"""Demonstrate a changed allowed packet and an unaffected boundary packet in each projection.
Only artificial test points are evaluated offline. No packets are sent.
"""
from pathlib import Path
from ipaddress import IPv4Address
import csv,json,sys,io,copy,hashlib
def check(x):
 if not x:raise ValueError("Decision or input binding mismatch")
def hit(box,p):
 return bool(p[4] & box[8]) and all(box[i*2] <= p[i] <= box[2*i+1] for i in range(4))
def first(rr,p):
 for j,r in enumerate(rr):
  if hit(r["box"],p):return r["action"],j
 return 'DENY','default'
cases=json.loads(Path(sys.argv[1] if len(sys.argv)>1 else '../bench_cases.json').read_text(encoding='utf8'))
plan=json.loads(Path('plan.json').read_text(encoding='utf8'))
rows=[]
for c,m in zip(cases,plan,strict=True):
 check(c['id']==m['id'] and c['N']==m['N'])
 b=(json.dumps(c,ensure_ascii=False,separators=(',',':'))+'\n').encode('utf8')
 check(hashlib.sha256(b).hexdigest()==m['source_hash'])
 old=c['rules'];new=copy.deepcopy(old)
 check(all(old[i]['prio']<=old[i+1]['prio'] for i in range(len(old)-1)))
 slot=next(i for i,r in enumerate(old) if r['action']=='ALLOW' and r['box'][4:6]==[0,65535])
 check(slot==m['slot']);new[slot]['box'][4]=1024
 box=old[slot]['box'];check(m['post']['box10'][:8]==new[slot]['box'][:8])
 # For a wildcard source use a documentation-only address. Otherwise choose the range midpoint.
 s=int(IPv4Address('198.51.100.1')) if box[:2]==[0,2**32-1] else (box[0]+box[1])//2
 d=(box[2]+box[3])//2;dp=(box[6]+box[7])//2;proto=1 if box[8]&1 else 2
 for sp in [1023,1024]:
  packet=[s,d,sp,dp,proto];before,a=first(old,packet);after,b=first(new,packet)
  check(a==slot and before=='ALLOW' and after==('DENY' if sp==1023 else 'ALLOW'))
  check(not any(hit(z,packet) for z in c['boxes']))
  rows.append(dict(id=m['id'],source_port=sp,before=before,after=after,slot_before=a,slot_after=b,in_prohibition=0))
out=io.StringIO(newline='');w=csv.DictWriter(out,fieldnames=rows[0],lineterminator='\n')
w.writeheader();w.writerows(rows);s=out.getvalue().encode('utf8')
if '--check' in sys.argv:check(Path('effect.csv').read_bytes()==s)
else:Path('effect.csv').write_bytes(s)
print(len(cases),'cases, each changes a decision at source port 1023 and preserves the paired allow at 1024.')
