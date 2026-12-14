"""Independent plaintext route check for the restricted 32-slot profile, offline only."""
import csv, json, hashlib, itertools, math, collections, statistics
from pathlib import Path
from statistics import median
assert __debug__
D=Path('summary')
def readrows(name):
    with (D/name).open(encoding='utf-8-sig',newline='')as f:return list(csv.DictReader(f))
def writecsv(name,rows):
    with (D/name).open('w',encoding='utf-8-sig',newline='')as f:
        tab=csv.DictWriter(f,fieldnames=list(rows[0]));tab.writeheader();tab.writerows(rows)
def relevant(r,action):
    return r is not None and r['action']==action and r['box'][6]<=25<=r['box'][7]
def inside(a,b):
    # True when the old rectangle a fits into b. All ranges are inclusive.
    if not a or not b or a['action']!=b['action']:return False
    x,y=a['box'],b['box']
    return y[2]<=x[2]<=x[3]<=y[3] and y[6]<=x[6]<=x[7]<=y[7]
def covers(d,box):
    return relevant(d,'DENY') and d['box'][2]<=box['box'][2] and box['box'][3]<=d['box'][3]
def validate(rules):
    # Exhaust the still-undecided destination space, independently of the endpoint implementation.
    pending=[(0,2**32-1)];count=0;locked=set()
    assert 0<len(rules)<=32
    for i,r in enumerate(rules):
        assert r['prio']==i+1
        if relevant(r,'ALLOW'):
            count+=1
            winners=[k for k,d in enumerate(rules[:i]) if covers(d,r)]
            score=lambda k:(k not in locked,-((rules[k]['box'][3]-rules[k]['box'][2]+1)*(rules[k]['box'][7]-rules[k]['box'][6]+1)),k)
            locked.add(min(winners,key=score))
        if not r['box'][6]<=25<=r['box'][7]:continue
        l,u=r['box'][2:4]
        out=[]
        for x,y in pending:
            if u<x or l>y:out.append((x,y));continue
            assert r['action']=='DENY'
            if x<l:out.append((x,l-1))
            if y>u:out.append((u+1,y))
        pending=out
    assert not pending and count<=8
    return locked
def independent_trace(c):
    a=c['stages'][0][1];locks=validate(a)
    for eid,(_,b) in zip(c['events'],c['stages'][1:]):
        checkpoint=validate(b)
        pairs=list(itertools.zip_longest(a,b))
        diffs=[j for j,(x,y) in enumerate(pairs) if x!=y]
        f=l=r=len(diffs)<=4
        for j in diffs:
            x,y=pairs[j]
            if relevant(y,'ALLOW') and not inside(y,x):f=l=r=False
            if relevant(x,'DENY') and not inside(x,y):
                f=False
                if not any(covers(h,x)for h in b[:j]):r=False
            if j in locks and not inside(x,y):l=False
        assert not f or l
        if not l:locks=checkpoint
        yield eid,len(diffs),['pure','freeze' if f else 'pure','freeze' if f else 'replace' if r else 'pure',
                 'lock' if l else 'ckpt','freeze' if f else 'lock' if l else 'ckpt']
        a=b
def changed_rule_dist(a,b):
    # Post hoc diagnostic only. Edit distance does not change any slots, routes or timings.
    row=list(range(len(b)+1))
    for i,ri in enumerate(a):
        cur=[i+1]
        for j,rj in enumerate(b):
            same=ri['action']==rj['action'] and ri['box']==rj['box']
            cur.append(min(row[j+1]+1,cur[j]+1,row[j]+(not same)))
        row=cur
    return row[-1]
def main():
    fields='full freeze replace lock hybrid'.split()
    ed={int(r['event']):r for r in readrows('eligible.csv')}
    diag=[]
    for f,source in [('routes.csv','private/runs.json'),('planned_routes.csv','data/cases.json')]:
        cases=json.loads(Path(source).read_bytes())['cases']
        expected=readrows(f)
        lookup={(int(v.get('case',v.get('run'))),int(v['step'])):v for v in expected}
        k=0
        for c in cases:
            for step,(event,edits,routes)in enumerate(independent_trace(c),1):
                k+=1;q=lookup[c['id'],step]
                assert q['group']==c['identity'] and q['month']==c['month'] and int(q['event'])==event
                assert edits==int(ed[event]['edits'])==int(q['edits'])
                assert routes==[q[z]for z in fields],(event,step,routes,[q[z]for z in fields])
                if f=='routes.csv':
                    a,b=c['stages'][step-1][1],c['stages'][step][1]
                    distance=changed_rule_dist(a,b)
                    assert 1<=distance<=edits
                    diag.append(dict(month=c['month'],event=event,slot_changes=edits,ordered_rule_distance=distance))
        assert k==len(expected)==len(lookup)
        print('Route choices validated',f,k)
    writecsv('slot_diagnostic.csv',diag)
    result=[];profile=[];conc=[];cohort_rows=[]
    members=json.loads(Path('summary/cohorts.json').read_bytes())
    pool=readrows('routes.csv');preplan=readrows('planned_routes.csv')
    for m in sorted({r['month']for r in pool}):
        pop=[r for r in pool if r['month']==m]
        diff=[r for r in diag if r['month']==m]
        groups=collections.defaultdict(list)
        for v in pop:groups[v['group']].append(v)
        def benefit(row):return row['freeze']=='pure' and row['lock']=='lock'
        def fraction(seq):return sum(map(benefit,seq))/len(seq)
        a=collections.Counter(r['group'] for r in pop if benefit(r))
        dominant=a.most_common(1)[0] if a else (None,0)
        mod=[r for r in pop if r['group']!=dominant[0]]
        over=sum(int(r['edits'])>4 for r in pop)
        counts=collections.Counter(r['group']for r in pop)
        item=dict(month=m,identities=len(groups),eligible=len(pop),over_four=over,within_four=len(pop)-over,
            slot_gt4_distance_le4=sum(r['slot_changes']>4>=r['ordered_rule_distance']for r in diff),
            full_avoided=sum(a.values()),rate_events=round(fraction(pop),7),
            rate_id_equal=round(statistics.mean(map(fraction,groups.values())),7),ids_with_avoidance=len(a),
            identity_median=round(median(map(fraction,groups.values())),7),
            leading_id_avoided=dominant[1],leading_id_total=counts[dominant[0]],
            share_leading_id=round(dominant[1]/sum(a.values()),7) if a else 0,
            rate_excluding_leading_id=round(fraction(mod),7)if mod else '',
            first_event_avoided=sum(benefit(s[0])for s in groups.values()),
            replace_route=sum(r['replace']=='replace' for r in pop),
            freeze_light=sum(r['freeze']=='freeze' for r in pop),
            all_full=sum(r['freeze']==r['replace']=='pure' and r['lock']==r['hybrid']=='ckpt' for r in pop))
        print(item,flush=True);result.append(item)
        for label,seqs in [('all',pop),('within_edit_limit',[r for r in pop if int(r['edits'])<=4])]:
            for k in fields:
                tot=collections.Counter(v[k]for v in seqs)
                profile.append(dict(month=m,population=label,method=k,updates=len(seqs),
                    **{t:tot[t]for t in ['pure','ckpt','freeze','replace','lock']}))
        for name in ['first','four','legacy']:
            base=[q for q in readrows('ranking.csv')if q['month']==m and q['cohort']==name]
            selected={q['case'] for q in base if q['selected']=='1'}
            sub=[r for r in preplan if r['case']in selected]
            if name=='first':sub=[v for v in sub if v['step']=='1']
            # Use the matching prefix of every eligible identity, preventing heavy-churn identities from dominating.
            allruns=collections.defaultdict(list)
            for v in pop:allruns[v['run']].append(v)
            allby={int(r['event']):r for r in pop}
            vals=[];observed=[]
            for r in base:
                ids=[int(x)for x in r['events'].split()]
                if name=='first':ids=ids[:1]
                val=sum(benefit(allby[x])for x in ids)
                vals.append(val)
                if r['selected']=='1':observed.append(sum(benefit(x)for x in sub if x['case']==r['case']))
            cohort_rows.append(dict(month=m,cohort=name,candidate_ids=len(base),timed_ids=len(selected),
                population_first_or_four_avoided=sum(vals)if name!='legacy' else '',
                population_ids_any=sum(x>0 for x in vals)if name!='legacy' else '',
                population_ids_all4=sum(x==4 for x in vals)if name=='four' else '',
                timed_events=len(sub),timed_avoided=sum(observed),timed_ids_any=sum(x>0 for x in observed),
                timed_ids_all4=sum(x==4 for x in observed)if name!='first' else ''))
    writecsv('population.csv',result);writecsv('route_counts.csv',profile);writecsv('sample_check.csv',cohort_rows)
    print('Census:',len(ed),'policy updates.',len(members),'timed histories.')
if __name__=='__main__':main()
