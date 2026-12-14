"""Cross-month, test-identity-disjoint comparison of Eq. (7) and a binary route rule.
Python 3.10+, standard library. Reads only ../prior and writes beside this script.
"""
import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median, mean

assert __debug__, "Run with assertions enabled."
HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/'prior'
MONTHS=['2024-01','2025-01','2026-01']
COHORTS={'first':1,'four':4}
ROUNDS=[1,2,3]
CLASS={('pure','lock'):'A',('pure','ckpt'):'F',('freeze','lock'):'L'}
names=['trials.json','raw.jsonl','timed_paths.csv','pairs.csv']
def read(name):
    with (SOURCE/name).open('r',encoding='utf-8-sig',newline='') as fh:
        return list(csv.DictReader(fh))
def write(name,rows):
    with (HERE/name).open('w',encoding='utf-8',newline='') as fh:
        output=csv.DictWriter(fh,fieldnames=list(rows[0]),lineterminator='\n')
        output.writeheader()
        for r in rows:output.writerow({k:round(v,6) if type(v)==float else v for k,v in r.items()})

meta=json.loads((SOURCE/'trials.json').read_bytes())
cases={c['id']:c for c in meta['cases']}
assert len(cases)==meta['total_cases']==129
assert len({(x['identity'],x['month']) for x in cases.values()})==129
assert sum(len(x['cohorts'])==2 for x in cases.values())==51
assert sum(1+len(x['events']) for x in cases.values())==528
assert len({(x['month'],e) for x in cases.values() for e in x['events']})==399
paths={(int(r['case']),int(r['step'])):r for r in read('timed_paths.csv') if r['mode']=='stable'}
assert len(paths)==399
raw={}
for line_n,line in enumerate((SOURCE/'raw.jsonl').read_bytes().splitlines(),1):
    row=json.loads(line)
    if row['mode']!='stable':continue
    k=(row['case'],row['trial'],row['ver'],row['method'])
    assert k not in raw and row['method'] in ['Freeze','Lock']
    assert math.isfinite(row['total_ms']) and row['total_ms']>0
    raw[k]=row
assert line_n==6336 and len(raw)==3168
# One record per distinct measured (case, trial, step) pair, regardless of cohort membership.
deltas={};profiles={};duration={}
for i,c in cases.items():
    codes=[]
    for v in range(len(c['events'])+1):
        if v:
            p=paths[i,v]
            assert p['identity']==c['identity'] and p['month']==c['month'] and int(p['event'])==c['events'][v-1]
            expected=(p['freeze'],p['lock'])
        else:expected=('pure','ckpt')
        codes.append(CLASS[expected] if v else 'I')
        for t in ROUNDS:
            f,l=(raw[i,t,v,m] for m in ['Freeze','Lock'])
            assert (f['type'],l['type'])==expected
            assert f['cfg']==l['cfg'] and f['group']==l['group']==c['tag']
            assert f['predecessor']==l['predecessor']==(raw[i,t,v-1,'Freeze']['cfg'] if v else '')
            deltas[i,t,v]=f['total_ms']-l['total_ms']
    profiles[i]=''.join(codes)
    for co in c['cohorts']:
        n=COHORTS[co]
        pair_diff=[]
        for t in ROUNDS:
            a,b=[sum(raw[i,t,v,m]['total_ms'] for v in range(n+1)) for m in ['Freeze','Lock']]
            assert math.isclose(a-b,sum(deltas[i,t,v] for v in range(n+1)),abs_tol=1e-7)
            pair_diff.append(a-b)
        duration[i,co]=median(pair_diff)
assert len(deltas)==1584 and len(duration)==180
assert set(c['month']for c in cases.values())==set(MONTHS)
cal=[];detail=[];splits=[]
for m in MONTHS:
    test=[i for i,c in cases.items()if c['month']==m]
    test_id={cases[i]['identity']for i in test}
    train=[i for i,c in cases.items()if c['month']!=m and c['identity'] not in test_id]
    train_id={cases[i]['identity']for i in train}
    assert train_id.isdisjoint(test_id)
    train_steps=defaultdict(list)
    for i,c in cases.items():
        role='fit' if i in train else 'test' if i in test else 'excluded'
        assert role!='excluded' or c['identity'] in test_id
        splits.append(dict(holdout=m,case=i,month=c['month'],identity=c['identity'],role=role))
    for i in train:
        for v,q in enumerate(profiles[i]):
            train_steps[q].extend(deltas[i,t,v] for t in ROUNDS)
    assert sum(map(len,train_steps.values()))==sum(len(profiles[i])*3 for i in train)
    rate={k:median(train_steps[k]) for k in 'ILAF' if train_steps[k]}
    for k in 'ILAF':
        cal.append(dict(holdout=m,fit_cases=len(train),fit_identities=len(train_id),excluded_cases=len(cases)-len(test)-len(train),
                        test_cases=len(test),test_identities=len(test_id),pair=k,steps=len(train_steps[k])//3,
                        paired_observations=len(train_steps[k]),median_ms=rate.get(k,'')))
    for i in test:
        c=cases[i]
        for co in c['cohorts']:
            n=COHORTS[co];q=profiles[i][:n+1]
            y=duration[i,co];assert y!=0
            winner='Lock' if y>0 else 'Freeze'
            rule='Lock' if 'A' in q else 'Freeze'
            missing=''.join(sorted(set(q)-set(rate)))
            r=dict(holdout=m,cohort=co,case=i,identity=c['identity'],path=q[1:],observed_ms=y,observed_winner=winner,
                  missing_rates=missing,estimate_ms='',error_abs_ms='',model_choice='',model_correct='',model_loss_ms='',
                  rule_choice=rule,rule_correct=int(rule==winner),rule_loss_ms=(0 if rule==winner else abs(y)))
            if not missing:
                pred=sum(rate[k] for k in q)
                model='Lock' if pred>0 else 'Freeze'
                r.update(estimate_ms=pred,error_abs_ms=abs(pred-y),model_choice=model,model_correct=int(model==winner),model_loss_ms=0 if model==winner else abs(y))
            detail.append(r)
assert len(detail)==180 and len(set((r['cohort'],r['case']) for r in detail))==180
summary=[]
for co in COHORTS:
    for m in MONTHS+['pooled']:
        ds=[r for r in detail if r['cohort']==co and (m=='pooled' or m==r['holdout'])]
        assert len(ds)==(90 if m=='pooled' else 30)
        ref=next(r for r in read('pairs.csv') if r['cohort']==co and r['month']==('all' if m=='pooled' else m) and
                 r['A']=='stable/Freeze'and r['B']=='stable/Lock'and r['measure']=='total')
        assert abs(float(ref['paired_ms'])-median(r['observed_ms']for r in ds))<1e-5
        assert int(ref['b_wins'])==sum(r['observed_winner']=='Lock'for r in ds)
        eligible=[r for r in ds if not r['missing_rates']]
        metrics=dict(holdout=m,cohort=co,n=len(ds),identities=len({r['identity'] for r in ds}),evaluable=len(eligible),
                     MAE_ms=mean(r['error_abs_ms']for r in eligible)if eligible else '',observed_Lock_wins=sum(r['observed_winner']=='Lock'for r in eligible))
        for method in ['model','rule']:
            metrics[method+'_correct']=sum(r[method+'_correct']for r in eligible)
            losses=[r[method+'_loss_ms'] for r in eligible]
            metrics[method+'_mean_loss_ms']=mean(losses) if losses else ''
            metrics[method+'_max_loss_ms']=max(losses) if losses else ''
        metrics['different_choices']=sum(r['model_choice']!=r['rule_choice']for r in eligible)
        summary.append(metrics)
write('split.csv',splits);write('calibration.csv',cal);write('predictions.csv',detail);write('metrics.csv',summary)
write('inputs.csv',[dict(file='prior/'+f,sha256=hashlib.sha256((SOURCE/f).read_bytes()).hexdigest()) for f in names])
print((HERE/'metrics.csv').read_text(encoding='utf8'))
