"""Pre-timing selection. No proof route, solver lock choice or latency is used in the broad samples."""
import hashlib, csv, gzip, json, collections, datetime, itertools
from pathlib import Path
from exit_policy import eligible as old_test, parse
from ingest import sha, write
assert __debug__
assert sha(Path('design.json').read_bytes())=='8df3979bf37862d63b522de7ec781ef0f019483741dff0b97997a36ff86ae12d'
plan=json.loads(Path('design.json').read_text())
p=Path('private')
summary=Path('summary');summary.mkdir(exist_ok=True)
def savecsv(name,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with (summary/name).open('w',encoding='utf-8-sig',newline='')as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for r in rows:writer.writerow({k:r.get(k,0)for k in fields})
MAX=2**32-1
def normalize(lines):
    if not lines or lines[-1] not in ['accept *:*','reject *:*']:return None
    try:r=tuple(parse(x) for x in lines)
    except ValueError:return None
    if any(not 1<=a<=b<=65535 for _,_,_,a,b in r):return None
    return r
def status(r):
    if not r:return 'unsupported',0
    if len(r)>32:return 'over32',0
    rt=[(d,x,y)for d,x,y,l,u in r if l<=25<=u]
    cuts=sorted({0,MAX+1}|{z for d,x,y in rt for z in (x,y+1)})
    risk=sum(not d for d,x,y in rt)
    if any(not next(d for d,x,y in rt if x<=z<=y) for z in cuts[:-1]):return 'noncompliant',risk
    if risk>8:return 'risk_over8',risk
    if any(not any(d and x<=lo and y>=hi for d,x,y in rt[:i]) for i,(deny,lo,hi)in enumerate(rt) if not deny):return 'depth_over0',risk
    return 'ok',risk
def expand(r):
    return [dict(prio=i+1,action='DENY' if d else 'ALLOW',box=[0,MAX,a,b,0,65535,l,u,1])for i,(d,a,b,l,u)in enumerate(r)]
policy=[[0,MAX,0,MAX,0,65535,25,25,1]]+[[0]*9 for _ in range(3)]
allstats=[];selected=[];pool=[];rows=[];candidates=[];srclookup={};assign={};allids={}
def groupname(g):return allids.setdefault(g,f'G{len(allids)+1:05d}')
def gap(a,b):return round((datetime.datetime.fromisoformat(b)-datetime.datetime.fromisoformat(a)).total_seconds()/3600,4)
def month(m):
    meta=json.loads((p/(m+'.meta.json')).read_text())
    with gzip.open(p/(m+'.json.gz'),'rt')as f:pol,groups=json.load(f)
    normalized=[normalize(t)for t in pol]; classes=[status(r)for r in normalized]
    stats=collections.Counter()
    aliases={k:groupname(k)for k in sorted(groups)}
    first={};four={};target={}
    linked=collections.Counter();eid={}
    runs=[];legacy=[];unique_keys=set();survivors=set();klegacy=set()
    for key in sorted(groups):
        series=sorted(groups[key].items())
        broad=[];strict=[];label=aliases[key]
        for (a,ra),(b,rb) in zip(series,series[1:]):
            if ra and rb and ra[0]==rb[0]:continue
            reason='conflict'
            if ra and rb:
                ia,ib=ra[0],rb[0]
                x,y=normalized[ia],normalized[ib]
                if x and y and x==y:continue
                if x and y:
                    unique_keys.add(key);stats['changes']+=1
                reason=next((z for z in ('unsupported','over32','noncompliant','risk_over8','depth_over0')if z in [classes[ia][0],classes[ib][0]]),'ok')
            if reason!='ok':
                stats['skip_'+reason]+=1
                if broad:runs.append((key,broad));broad=[]
                if strict:legacy.append((key,strict));strict=[]
                continue
            n=sum(a1!=b1 for a1,b1 in itertools.zip_longest(x,y))
            assert n>0
            risk_a,risk_b=classes[ia][1],classes[ib][1]
            legacy_ok=bool(old_test((x,None,ra[1]),(y,None,rb[1])))
            tag=len(rows)+1
            item=dict(event=tag,month=m,identity=label,from_member=ra[2],to_member=rb[2],
                      from_sha256=ra[3],to_sha256=rb[3],hours=gap(a,b),before_rules=len(x),after_rules=len(y),
                      before_risks=risk_a,after_risks=risk_b,edits=n,legacy=int(legacy_ok))
            rows.append(item)
            eid[tag]=(ia,ib)
            broad.append(tag);survivors.add(key);stats['eligible']+=1
            if legacy_ok:strict.append(tag);stats['legacy_eligible']+=1;klegacy.add(key)
            elif strict:legacy.append((key,strict));strict=[]
            if n>4:stats['edits_over4']+=1
            if risk_a==risk_b==0:stats['zero_risk_both']+=1
            if item['hours']>24:stats['gap_over24']+=1
        if broad:runs.append((key,broad))
        if strict:legacy.append((key,strict))
    def chain(ids):
        a=eid[ids[0]][0];states=[a]
        for t in ids:
            aa,bb=eid[t]
            assert normalized[states[-1]]==normalized[aa]
            states.append(bb)
        return states
    def pack(key,ids,idnum):
        v=chain(ids)
        return dict(id=idnum,tag=m+'_'+aliases[key]+'_'+str(ids[0]),identity=aliases[key],month=m,events=ids,
              stages=[['initial' if j==0 else 'observed',expand(normalized[i])]for j,i in enumerate(v)])
    for key,seq in runs:
        first.setdefault(key,seq[:4])
        if len(seq)>=4:four.setdefault(key,seq[:4])
        pool.append(pack(key,seq,len(pool)+1))
    for key,seq in legacy:
        if len(seq)>=4:target.setdefault(key,seq[:4])
    stats.update(dict(changing_ids=len(unique_keys),eligible_ids=len(survivors),eligible_runs=len(runs),four_ids=len(four),legacy_ids=len(klegacy),legacy_runs=len(legacy),legacy_four_ids=len(target)))
    for name,bank,maximum in [('first',first,30),('four',four,30),('legacy',target,155)]:
        ordered=sorted(bank,key=lambda g:sha((plan['selection_seed']+'|'+m+'|'+g).encode()))
        for rank,g in enumerate(ordered,1):
            seq=bank[g]
            if rank<=maximum:
                ids=tuple(seq)
                if ids not in assign:
                    rec=pack(g,seq,len(selected)+1);rec['cohorts']=[]
                    selected.append(rec);assign[ids]=rec
                item=assign[ids];item['cohorts'].append(name);case=item['id']
            else:case=0
            candidates.append(dict(month=m,group=aliases[g],cohort=name,rank=rank,selected=int(rank<=maximum),case=case,events=' '.join(map(str,seq))))
        stats[name+'_n']=min(maximum,len(bank))
    assert stats['eligible']==sum(len(seq)for _,seq in runs)
    assert stats['changes']==stats['eligible']+sum(stats['skip_'+r]for r in ['over32','noncompliant','risk_over8','depth_over0'])
    obj={k:meta.get(k,0) for k in ['month','files','rsa_verified','identities','raw_distinct_policies','duplicate_time','conflict_times']}
    obj.update(stats);allstats.append(obj)
    print(json.dumps(obj),flush=True)
for m in plan['months']:month(m)
savecsv('selection.csv',allstats);savecsv('eligible.csv',rows);savecsv('ranking.csv',candidates)
timed=[{k:v for k,v in r.items() if k!='stages'}for r in selected]
write(summary/'cohorts.json',timed)
for path,cases in [(p/'runs.json',pool),(Path('data/cases.json'),selected)]:
    b=json.dumps(dict(policy=policy,cases=cases),separators=(',',':')).encode()
    path.write_bytes(b)
    print(path,len(cases),sum(len(c['events'])for c in cases),sha(b))
meta=dict(cases_sha256=sha(Path('data/cases.json').read_bytes()),population_sha256=sha((p/'runs.json').read_bytes()),cases=len(selected),scheduled_proofs=sum(len(c['stages'])*15 for c in selected),monthly=allstats)
write('data/input_check.json',meta)
print(meta['scheduled_proofs'],'planned proofs')
