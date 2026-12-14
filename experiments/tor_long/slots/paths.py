"""Table generation and replay checks. No timings needed. Reads pseudonymous summaries."""
import json,csv,collections,sys,statistics,itertools
from pathlib import Path
from statistics import median,mean
from collections import Counter,defaultdict
from verify_layout import readcsv,modes
assert __debug__
D=Path(sys.argv[1])if len(sys.argv)>1 else Path('summary')
D.mkdir(exist_ok=True,parents=True)
def emit(file,records):
    with (D/(file+'.csv')).open('w',encoding='utf-8-sig',newline='')as f:
        t=csv.DictWriter(f,fieldnames=records[0]);t.writeheader()
        t.writerows([{k:round(v,8)if isinstance(v,float)else v for k,v in r.items()} for r in records])
A=readcsv('summary/layout_paths.csv')
months=sorted(set(x['month']for x in A))
traces=json.loads(Path('summary/trials.json').read_bytes())['cases']
paths={(r['case'],r['step'],r['mode']):r for r in readcsv('summary/timed_paths.csv')}
check={(r['run'],r['version'],r['mode']):r for r in readcsv('summary/checks.csv')}
roles=['freeze','replace','lock','hybrid']
idx={(r['event'],r['mode']):r for r in A}
base={r['event']:r for r in readcsv('source/routes.csv')}
old={r['event']:r for r in readcsv('source/slot_diagnostic.csv')}
new={(r['event'],r['mode']):r for r in readcsv('summary/runs.csv')}
assert len(base)==7946 and len(A)==len(idx)==4*len(base)
for r in A:
    s=base[r['event']];mode=r['mode']
    assert (r['month'],r['group'],r['step'],r['run'])==(s['month'],s['group'],s['step'],s['run'])
    if mode=='ordinal':assert all(s[k]==r[k]for k in ['edits']+roles)
    lb=max(int(r['before']),int(r['after']))-int(r['lcs'])
    assert 0<lb==int(r['minimum'])<=int(r['edits'])
    if mode=='stable':assert lb==int(r['edits'])
    if mode in ['ordinal','stable']:assert all(new[r['event'],mode][k]==r[k]for k in ['edits']+roles)
for r in paths.values():
    s=idx[r['event'],r['mode']]
    assert all(r[k]==s[k]for k in ['edits','freeze','lock','month','step'])
    assert r['layout_sha256']==check[s['run'],s['step'],s['mode']]['layout_sha256']
rank=readcsv('source/ranking.csv')
for co in ('first','four'):
    want={(int(q['case']),q['month'],q['group'])for q in rank if q['cohort']==co and q['selected']=='1'}
    got={(q['id'],q['month'],q['identity'])for q in traces if co in q['cohorts']}
    assert len(want)==90 and want==got
    for q in rank:
        if q['cohort']!=co or q['selected']!='1':continue
        ev=next(c['events']for c in traces if c['id']==int(q['case']))
        n=1 if co=='first'else 4
        assert [int(i) for i in q['events'].split()[:n]]==ev[:n]
allkeys=months+['all']
mat=[];counts=[];weights=[];subset=[];reasons=[];strata=[]
def measure(b):
    return sum(b)
def full(x,k):return x[k] in ('ckpt','pure')
def frac(ids,fn):return sum(fn(x) for x in ids)/len(ids)
for m in allkeys:
    target=[eid for eid,r in base.items() if m in ('all',r['month'])]
    row=[idx[e,'ordinal']for e in target]
    st=[idx[e,'stable']for e in target]
    for mode in modes:
        u=[idx[e,mode]for e in target]
        ed=[int(x['edits']) for x in u]
        counts.append(dict(month=m,mode=mode,n=len(ed),mean_slots=mean(ed),median_slots=median(ed),p95=sorted(ed)[(95*len(ed)+99)//100-1],
           one=ed.count(1),over4=sum(k>4 for k in ed),within4=sum(k<=4 for k in ed),**{k+'_full':sum(full(r,k) for r in u)for k in roles},
           both_light=sum(not full(r,'freeze')and not full(r,'lock')for r in u),lock_saves=sum(full(r,'freeze')and not full(r,'lock')for r in u)))
    for criterion in ['over4']+roles:
        fail=lambda r:int(r['edits'])>4 if criterion=='over4' else full(r,criterion)
        fl=Counter((int(fail(a)),int(fail(b)))for a,b in zip(row,st))
        mat.append(dict(month=m,criterion=criterion,n=len(row),both_pass=fl[0,0],recovered=fl[1,0],regressed=fl[0,1],both_fail=fl[1,1]))
        if criterion not in ('over4','freeze','lock'):continue
        clusters=defaultdict(list)
        for a,b in zip(row,st):clusters[a['month'],a['group']].append((a,b))
        by_id={k:mean(int(fail(a))-int(fail(b))for a,b in v)for k,v in clusters.items()}
        leader=max(clusters,key=lambda k:sum(int(fail(a))-int(fail(b))for a,b in clusters[k]))
        minus=[x for k,y in clusters.items()if k!=leader for x in y]
        no_leader=mean(int(fail(a))-int(fail(b)) for a,b in minus)
        weights.append(dict(month=m,criterion=criterion,identity_months=len(by_id),unique_ids=len({k[1]for k in by_id}),
              improved=sum(d>0 for d in by_id.values()),same=sum(d==0 for d in by_id.values()),worse=sum(d<0 for d in by_id.values()),
              equal_weight_mean=mean(by_id.values()),equal_weight_median=median(by_id.values()),
              leader_contribution=sum(int(fail(a))-int(fail(b))for a,b in clusters[leader]),no_leader=no_leader))
    for mode in ['ordinal','stable']:
        for k in ('F_reason','L_reason'):
            for reason,n in Counter(new[e,mode][k]or 'LIGHT' for e in target).items():
                reasons.append(dict(month=m,mode=mode,method=k[0],reason=reason,count=n))
    for key,pred in [('recovered',lambda a,b:int(a['edits'])>4>=int(b['edits'])),('still_large',lambda a,b:int(b['edits'])>4),('originally_within',lambda a,b:int(a['edits'])<=4)]:
        t=[b for a,b in zip(row,st)if pred(a,b)]
        strata.append(dict(month=m,origin=key,n=len(t),freeze_light=sum(x['freeze']=='freeze' for x in t),lock_light=sum(x['lock']=='lock'for x in t),new_1=sum(int(x['edits'])==1 for x in t),
             distance_1=sum(int(old[x['event']]['ordered_rule_distance'])==1 for x in t),
             same_length=sum(x['before']==x['after']for x in t),insert=sum(int(x['before'])<int(x['after']) for x in t),delete=sum(int(x['before'])>int(x['after']) for x in t)))
    for co,k in [('first',1),('four',4)]:
        for label in ['frame','sample']:
            seq=[r['events'].split()[:k]for r in rank if r['cohort']==co and m in ('all',r['month']) and (label=='frame'or r['selected']=='1')]
            for mode in ['ordinal','stable']:
                ds=[[idx[e,mode]for e in y]for y in seq]
                u=list(itertools.chain.from_iterable(ds))
                avoids=[sum(full(q,'freeze')and not full(q,'lock')for q in group) for group in ds]
                subset.append(dict(month=m,cohort=co,source=label,mode=mode,n=len(seq),events=len(u),
                    over4=sum(int(x['edits'])>4 for x in u),freeze_full=sum(full(x,'freeze')for x in u),lock_full=sum(full(x,'lock')for x in u),
                    avoided=sum(avoids),any_avoided=sum(x>0 for x in avoids),all_avoided=avoids.count(k)))
for name,rows in [('census',counts),('changes',mat),('identity',weights),('frames',subset),('fallback',reasons),('origin',strata)]:emit(name,rows)
print('All event joins and all sampled prefixes verified.')
