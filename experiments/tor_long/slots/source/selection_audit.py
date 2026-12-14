"""Check inclusion and hash order independently of measured elapsed times.

Does not import a proof engine, proof plan or timing log. Recompute every permitted prefix
from the untimed event inventory and the pseudonym map, then inspect the representation
of types of change. The secondary diagnostic is descriptive, not a significance test.
"""
import json,csv,gzip,math,hashlib,collections,statistics,itertools
from pathlib import Path
from check_routes import readrows,writecsv
assert __debug__
config=json.loads(Path('design.json').read_text())
M=config['months']
events=readrows('eligible.csv')
pop=readrows('routes.csv')
rank=readrows('ranking.csv')
timed=json.loads(Path('summary/cohorts.json').read_text())
# Rebuild the anonymous ID mapping from all observed keys. No source addresses in the outputs.
keys={}
for m in M:
    with gzip.open(Path('private')/(m+'.json.gz'),'rt')as f:
        group=json.load(f)[1]
        for k in sorted(group):keys.setdefault(k,'G%05d'%(len(keys)+1))
        del group
reversed_keys={v:k for k,v in keys.items()}
assert len(keys)==len(reversed_keys)
def digest(m,code):
    return hashlib.sha256((config['selection_seed']+'|'+m+'|'+reversed_keys[code]).encode()).hexdigest()
def dist(N,K,n):
    denom=math.comb(N,n)
    return {i:math.comb(K,i)*math.comb(N-K,n-i)/denom for i in range(max(0,n-N+K),min(K,n)+1)}
def q(d,prob):
    s=0
    for k in sorted(d):
        s+=d[k]
        if s+1e-12>=prob:return k
    raise ArithmeticError
def conv(a,b):
    r=collections.defaultdict(float)
    for i,p in a.items():
        for j,v in b.items():r[i+j]+=v*p
    return dict(r)
def compare():
    inventory=collections.defaultdict(list)
    for row in pop:inventory[(row['month'],row['group'],row['run'])].append(int(row['event']))
    meta={int(r['event']):r for r in events}
    by_event={int(r['event']):r for r in pop}
    def opportunity(ids):
        return int(any(by_event[x]['freeze']=='pure' and by_event[x]['lock']=='lock' for x in ids))
    records=[];codes_seen=set();screen_counts=[]
    for co in ['first','four','legacy']:
        all_dist={0:1};all_K=all_N=all_n=all_k=0
        for month in M:
            bucket={}
            for (mo,tag,run),ids in sorted(inventory.items(),key=lambda e:e[1][0]):
                if mo!=month:continue
                if co=='first':bucket.setdefault(tag,ids[:4])
                if co=='four' and len(ids)>=4:bucket.setdefault(tag,ids[:4])
                if co=='legacy':
                    for eligible,subset in itertools.groupby(ids,lambda e:meta[e]['legacy']=='1'):
                        a=list(subset)
                        if eligible and len(a)>=4:bucket.setdefault(tag,a[:4])
            chosen=sorted(bucket,key=lambda v:digest(month,v))
            cap=155 if co=='legacy'else 30
            actual=sorted([r for r in rank if r['month']==month and r['cohort']==co],key=lambda v:int(v['rank']))
            assert len(actual)==len(chosen)
            for i,(row,key)in enumerate(zip(actual,chosen),1):
                assert row['group']==key and int(row['rank'])==i and list(map(int,row['events'].split()))==bucket[key]
                assert int(row['selected'])==int(i<=cap)
                if i<=cap:
                    case=timed[int(row['case'])-1]
                    assert case['identity']==key and case['month']==month and case['events']==bucket[key] and co in case['cohorts']
                    codes_seen.add((case['id'],co))
                else:assert int(row['case'])==0
            screen_counts.append(dict(month=month,cohort=co,frame=len(bucket),selected=min(cap,len(bucket))))
            if co=='legacy':continue
            N=len(bucket);n=min(cap,N);z=1 if co=='first'else 4
            K=sum(opportunity(ids[:z])for ids in bucket.values())
            k=sum(opportunity(bucket[g][:z])for g in chosen[:cap])
            d=dist(N,K,n)
            all_K+=K;all_N+=N;all_n+=n;all_k+=k;all_dist=conv(all_dist,d)
            records.append(dict(cohort=co,month=month,frame=N,any_avoided_frame=K,sample=n,any_avoided_sample=k,expectation=n*K/N,ref025=q(d,.025),ref975=q(d,.975)))
        if co!='legacy':
            records.append(dict(cohort=co,month='pooled',frame=all_N,any_avoided_frame=all_K,sample=all_n,any_avoided_sample=all_k,
                                expectation=sum(x*p for x,p in all_dist.items()),ref025=q(all_dist,.025),ref975=q(all_dist,.975)))
    assert codes_seen=={(c['id'],co)for c in timed for co in c['cohorts']}
    print('All hash ranks verified:',len(codes_seen),'memberships',len(timed),'distinct month-by-identity records,',len(set(c['identity']for c in timed)),'unique identities')
    writecsv('inclusion.csv',screen_counts);writecsv('sampling_diagnostic.csv',records)
if __name__=='__main__':compare()
