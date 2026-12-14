"""Cross-check older filter before the current profile and record hash sort scores."""
from pathlib import Path
import csv,json,gzip,hashlib
from exit_policy import eligible,parse
from check_routes import readrows,writecsv
assert __debug__
d=json.loads(Path('design.json').read_text())
def h(x):return hashlib.sha256(x.encode()).hexdigest()
events=readrows('eligible.csv')
labels={}
rank=readrows('ranking.csv')
report=[];scores=[]
for m in d['months']:
    with gzip.open(Path('private')/(m+'.json.gz'),'rt')as f:catalog,groups=json.load(f)
    policies=[tuple(map(parse,p))for p in catalog]
    old=set();num=0;qualify={}
    for key in sorted(groups):
        tag=labels.setdefault(key,'G%05d'%(len(labels)+1))
        series=sorted(groups[key].items())
        length=0
        for (ta,a),(tb,b) in zip(series,series[1:]):
            if a is None or b is None:
                length=0
                continue
            x,y=policies[a[0]],policies[b[0]]
            if x==y:continue
            num+=1
            if eligible((x,None,a[1]),(y,None,b[1])):
                old.add((tag,a[2],b[2]))
                length+=1
                if length==4:qualify.setdefault(tag,b[2])
            else:length=0
    selected={(r['identity'],int(r['from_member']),int(r['to_member']))for r in events if r['month']==m and r['legacy']=='1'}
    assert old==selected
    last={r['event']:int(r['to_member'])for r in events}
    assert qualify=={r['group']:last[r['events'].split()[-1]]for r in rank if r['month']==m and r['cohort']=='legacy'}
    report.append(dict(month=m,all_changes=num,legacy_changes=len(old),legacy_identities=len(set(x[0]for x in old)),legacy_four=len(qualify)))
    g={v:k for k,v in labels.items()}
    for co in ['first','four','legacy']:
        prev=''
        for r in rank:
            if r['month']!=m or r['cohort']!=co:continue
            score=h(d['selection_seed']+'|'+m+'|'+g[r['group']])
            assert score>prev
            scores.append(dict(month=m,group=r['group'],cohort=co,rank=r['rank'],included=r['selected'],sha256_score=score))
            prev=score
assert len(scores)==len(rank)
print(report)
writecsv('selection_scores.csv',scores)
writecsv('legacy_crosscheck.csv',report)
