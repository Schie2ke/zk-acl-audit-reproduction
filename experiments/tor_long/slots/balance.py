"""Post hoc representation checks. These do not change any selections or primary estimates."""
from pathlib import Path
import sys,csv,collections
from statistics import median
from verify_layout import readcsv
assert __debug__
D=Path(sys.argv[1]) if len(sys.argv)>1 else Path('summary')
rank=readcsv('source/ranking.csv')
r={v['event']:v for v in readcsv('summary/runs.csv')if v['mode']=='stable'}
with (D/'paired_cases.csv').open(encoding='utf-8-sig',newline='') as f:
    pairs=[u for u in csv.DictReader(f)if u['A']=='stable/Freeze' and u['B']=='stable/Lock']
results=[];hist=[]
for co,k in [('first',1),('four',4)]:
    data=[v for v in pairs if v['cohort']==co]
    assert len(data)==90
    for group in ['frame','sample']:
        frm=[z for z in rank if z['cohort']==co and(group=='frame'or z['selected']=='1')]
        a=collections.Counter(sum(r[e]['lock']=='lock'and r[e]['freeze']=='pure' for e in z['events'].split()[:k])for z in frm)
        hist.append(dict(cohort=co,group=group,n=len(frm),**{'avoided_'+str(i):a[i]for i in range(5)}))
    ds=collections.defaultdict(list)
    for q in data:ds[q['identity']].append(float(q['paired_ms']))
    xs=[median(v) for v in ds.values()]
    results.append(dict(cohort=co,distinct_ids=len(xs),different_months_per_id_max=max(map(len,ds.values())),median_ms=median(xs),identity_wins=sum(x>0 for x in xs)))
for name,rows in [('opportunities',hist),('equal_ids',results)]:
    with (D/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    for row in rows:print(row)
