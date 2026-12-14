"""Rebuild timing tables from paired trials and precomputed paths. Python 3.12 stdlib."""
import sys,csv,statistics,collections,hashlib,random,math,json
from collections import Counter,defaultdict
from statistics import median as med
from pathlib import Path
from verify_layout import readcsv
assert __debug__
root=Path(sys.argv[1])if len(sys.argv)>1 else Path('evidence')
dest=Path(sys.argv[2])if len(sys.argv)>2 else Path('summary')
dest.mkdir(parents=True,exist_ok=True)
def read(path):return json.loads(Path(path).read_bytes())
def sha(f):return hashlib.sha256(Path(f).read_bytes()).hexdigest()
def save(name,rows):
    with (dest/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader()
        for r in rows:w.writerow({k:round(v,6)if isinstance(v,float)else v for k,v in r.items()})
def quant(v,q):return sorted(v)[math.ceil(q*len(v))-1]
def boot(vals,labels):
    ids=defaultdict(list)
    for x,g in zip(vals,labels):ids[g].append(x)
    rr=random.Random(43032);groups=sorted(ids)
    stats=[med([x for g in rr.choices(groups,k=len(groups)) for x in ids[g]]) for _ in range(10000)]
    return quant(stats,.025),quant(stats,.975)
schedule=read('summary/trials.json')
cases={c['id']:c for c in schedule['cases']}
paths={(int(r['case']),r['mode'],int(r['step'])):r for r in readcsv('summary/timed_paths.csv')}
plan=read(root/'plan.json')
data=[json.loads(s)for s in (root/'raw.jsonl').read_bytes().splitlines()]
pairs=[('ordinal','Freeze'),('ordinal','Lock'),('stable','Freeze'),('stable','Lock')]
phases='input_ms export_ms parse_ms commit_ms sign_ms prep_ms witness_ms prover_wall_ms encode_ms tcp_ms decode_ms verify_ms'.split()
limits=dict(pure=86800,ckpt=103848,lock=31120,freeze=30148)
idx=0;records={};timings={};inputs={};commits={};order=Counter();stage=[];steps=defaultdict(list)
assert len(plan)==len(cases)*3 and {(a['id'],a['rep']) for a in plan}=={(i,t)for i in cases for t in [1,2,3]}
months=sorted({c['month']for c in cases.values()})
for entry in plan:
    i,t=entry['id'],entry['rep'];c=cases[i];month=c['month'];num=len(c['events'])
    assert sorted(entry['order'])==[0,1,2,3]
    for p,j in enumerate(entry['order'],1):
        m,a=pairs[j];order[month,t,j,p]+=1
        subset=data[idx:idx+num+1];idx+=len(subset)
        assert len(subset)==num+1
        for v,r in enumerate(subset):
            kind=r['type'];assert r['constraints']==limits[kind]
            assert (i,t,j,p,m,a,c['tag'],v)==tuple(r[k] for k in ['case','trial','order','position','mode','method','group','ver'])
            assert r['predecessor']==(subset[v-1]['cfg']if v else '')
            assert inputs.setdefault((i,v),r['input_bytes'])==r['input_bytes']
            assert commits.setdefault((i,m,v),r['cfg'])==r['cfg']
            if not v:
                assert kind==('pure' if a=='Freeze'else 'ckpt')and r['changed']==0
            else:
                expected=paths[i,m,v]
                assert kind==expected[a.lower()] and r['reason']==expected[a[0]+'_reason'] and r['changed']==int(expected['edits'])
            assert all(math.isfinite(r[z]) and r[z]>=0 for z in phases)
            assert abs(sum(r[z]for z in phases)-r['total_ms'])<.00001 and r['total_ms']>0 and r['proof_ms']>0
            steps[kind].append(r)
        records[i,t,j]=subset
        times=[r['total_ms']for r in subset]
        timings[i,t,j]=times
        stage.append(dict(case=i,month=month,identity=c['identity'],trial=t,position=p,mode=m,method=a,
            updates=num,initial_ms=times[0],first_total=sum(times[:2]),total_ms=sum(times),
            update_ms=sum(times[1:]),mapping_ms=sum(r['export_ms']for r in subset),route=' '.join(r['type']for r in subset)))
assert idx==len(data)==schedule['scheduled']==6336 and len(commits)==1056 and len(records)==1548
for m in months:
    for t in [1,2,3]:
        for j in range(4):
            ns=[order[m,t,j,p]for p in [1,2,3,4]];assert max(ns)-min(ns)<=1
save('chains',stage)
costs=[]
for typ,rv in sorted(steps.items()):
    costs.append(dict(circuit=typ,proofs=len(rv),constraints=limits[typ],
        **{k:med(r[k]for r in rv)for k in phases+['total_ms','proof_ms','r1cs_ms','bytes']}))
save('costs',costs)
tech=[]
for m in ['ordinal','stable']:
    for z in ['initial','observed']:
        rr=[r for r in data if r['mode']==m and r['op']==z]
        xs=[r['export_ms']for r in rr]
        tech.append(dict(mode=m,phase=z,count=len(xs),median_map_ms=med(xs),p95_map_ms=quant(xs,.95),
            median_precommit_ms=med(r['input_ms']+r['parse_ms']+r['export_ms']for r in rr)))
save('overhead',tech)
def time(i,t,j,n,what='total'):
    xs=timings[i,t,j]
    if what=='init':return xs[0]
    return sum(xs[int(what=='updates'):n+1])
def label(j):return '/'.join(pairs[j])
summ=[];results=[];individual=[];rounds=[];prefix=[];strata=[]
for co,n in [('first',1),('four',4)]:
    for m in months+['all']:
        ids=[i for i,c in cases.items()if co in c['cohorts'] and m in ('all',c['month'])]
        labs=[cases[i]['identity'] for i in ids];assert len(ids)==(90 if m=='all'else 30)
        header=dict(cohort=co,month=m,observations=len(ids),unique_ids=len(set(labs)))
        for j in range(4):
            ts=[[med(time(i,t,j,n,z)for t in [1,2,3])for i in ids]for z in ('init','updates','total')]
            full=sum(paths[i,pairs[j][0],v][pairs[j][1].lower()]in ('pure','ckpt') for i in ids for v in range(1,n+1))
            summ.append(dict(**header,mode=pairs[j][0],method=pairs[j][1],init_ms=med(ts[0]),updates_ms=med(ts[1]),total_ms=med(ts[2]),
                         q25_ms=quant(ts[2],.25),q75_ms=quant(ts[2],.75),full_updates=full,all_updates=len(ids)*n))
        for a,b in [(0,2),(1,3),(0,1),(2,3)]:
            h=dict(**header,A=label(a),B=label(b))
            for what in ['init','updates','total']:
                ds=[];pc=[];trials=defaultdict(list);robust=0;gs=defaultdict(list)
                for i in ids:
                    ls=[(time(i,t,a,n,what),time(i,t,b,n,what))for t in [1,2,3]]
                    differences=[x-y for x,y in ls];d=med(differences);pct=med(100*(x-y)/x for x,y in ls)
                    ds.append(d);pc.append(pct);robust+=int(min(differences)>0)
                    for t,val in enumerate(differences,1):trials[t].append(val)
                    if what=='total':
                        z=sum(paths[i,'stable',v]['freeze']=='pure' and paths[i,'stable',v]['lock']=='lock'for v in range(1,n+1))
                        gs[z].append(d)
                        if m!='all':individual.append(dict(**h,case=i,identity=cases[i]['identity'],avoided_stable=z,paired_ms=d,pct=pct,rounds_faster=sum(dv>0 for dv in differences)))
                low,high=boot(ds,labs)if what=='total'and m=='all'else ('','')
                r=dict(**h,measure=what,paired_ms=med(ds),paired_pct=med(pc),b_wins=sum(v>0 for v in ds),a_wins=sum(v<0 for v in ds),ties=ds.count(0),b_faster_all_rounds=robust,ci025=low,ci975=high)
                results.append(r)
                if what=='total':
                    for t,xs in trials.items():rounds.append(dict(**h,trial=t,median_ms=med(xs),b_wins=sum(x>0 for x in xs)))
                    if m=='all':
                        print(co,label(a),label(b),round(med(ds),2),round(med(pc),2),r['b_wins'],round(low,1),round(high,1))
                        if a==2 and b==3:
                            for x,d in sorted(gs.items()):strata.append(dict(**h,avoided=x,n=len(d),ms=med(d),lock_faster=sum(y>0 for y in d)))
            if co=='four':
                for k in range(5):
                    vs=[med(time(i,t,a,k)-time(i,t,b,k)for t in [1,2,3])for i in ids]
                    prefix.append(dict(**h,updates=k,paired_ms=med(vs),b_wins=sum(v>0 for v in vs)))
for name,values in [('timing',summ),('pairs',results),('paired_cases',individual),('trials_by_round',rounds),('prefixes',prefix),('by_avoided',strata)]:save(name,values)
meta=dict(proofs=len(data),chains=len(records),states=len(commits),raw_sha256=sha(root/'raw.jsonl'),order_sha256=sha(root/'plan.json'),
        clock_first=data[0]['clock'],clock_last=data[-1]['clock'],total_s=sum(r['total_ms'] for r in data)/1000,
        proof_types={t:len(u)for t,u in steps.items()})
(dest/'timing.json').write_bytes((json.dumps(meta,indent=2)+'\n').encode())
print(meta)
