"""Independent exporter and path verification. Requires the reconstructed runs.json.
Checks all 32 physical slots, both labels and rule bodies, not just one policy slice.
"""
from pathlib import Path
from hashlib import sha256
import json,csv,functools,collections,itertools
assert __debug__
MAX=1<<32
modes=['ordinal','slots','labels','stable']
out=Path('summary')
def readcsv(name):
    with Path(name).open(encoding='utf-8-sig',newline='')as f:return list(csv.DictReader(f))
def write(name,rows):
    with (out/name).open('w',encoding='utf-8-sig',newline='')as f:
        dw=csv.DictWriter(f,fieldnames=list(rows[0]));dw.writeheader();dw.writerows(rows)
def physical_order(table):
    return sorted([i for i,v in enumerate(table) if v],key=lambda i:(table[i][0],i))
def choose(old,new):
    # Independent top-down recurrence for longest ordered sequence.
    @functools.lru_cache(None)
    def score(i,j):
        if i==len(old) or j==len(new):return ()
        if old[i]==new[j]:return ((i,j),)+score(i+1,j+1)
        return max(score(i+1,j),score(i,j+1),key=len)
    return list(score(0,0))
def build(before,raw,mode):
    # Complete rule body; the only mutable metadata is the numeric label.
    b=[(q['action'],*q['box']) for q in raw];active=physical_order(before)
    a=[before[k][1] for k in active]
    anchors=choose(a,b);n=len(b);m=len(a)
    sl=[None]*n;labels=[None]*n
    for i,j in anchors:sl[j]=active[i]
    stops=[(-1,-1)]+anchors+[(m,n)]
    for (i,j),(z,t)in itertools.pairwise(stops):
        for p,q in zip(range(i+1,z),range(j+1,t)):sl[q]=active[p]
    for k,p in enumerate(sl):
        if p is not None:labels[k]=before[p][0]
    # Runs of unassigned labels sit between immutable labels or one of the sentinels.
    fixed=[-1]+[i for i,v in enumerate(labels)if v is not None]+[n]
    labels.append(MAX)
    for p,q in itertools.pairwise(fixed):
        lo=0 if p<0 else labels[p];hi=labels[q]
        if hi-lo<q-p:
            labels=[MAX*k//(n+1) for k in range(1,n+1)]
            break
        for w in range(p+1,q):labels[w]=lo+(hi-lo)*(w-p)//(q-p)
    spare=iter(sorted(set(range(32))-set(sl),key=lambda k:(before[k] is None,k)))
    table=[None]*32
    for j in range(n):
        slot=j if mode in ('ordinal','labels')else sl[j] if sl[j] is not None else next(spare)
        label=j+1 if mode in ('ordinal','slots')else labels[j]
        assert table[slot] is None and 0<label<MAX
        table[slot]=(label,b[j])
    perm=physical_order(table)
    assert [table[k][1]for k in perm]==b and len(set(table[k][0]for k in perm))==len(b)
    pairs=[[k,table[k][0]]for k in perm]
    sig=sha256(json.dumps(pairs,separators=(',',':')).encode()).hexdigest()
    return table,sig,len(anchors),max(m,n)-len(anchors)
# The normalized box has constant wildcard source, wildcard source ports and TCP.
def hit(r,act):return r and r[1][0]==act and r[1][7]<=25<=r[1][8]
def covers(den,other):
    return hit(den,'DENY')and den[1][3]<=other[1][3]and other[1][4]<=den[1][4]
def includes(x,y):
    return x and y and x[1][0]==y[1][0] and x[1][3]<=y[1][3]<=y[1][4]<=x[1][4] and x[1][7]<=y[1][7]<=y[1][8]<=x[1][8]
def checkpoint(t):
    locked=set()
    for i,r in enumerate(t):
        if not hit(r,'ALLOW'):continue
        picks=[s for s,d in enumerate(t) if covers(d,r) and (d[0],s)<(r[0],i)]
        assert picks
        def key(s):
            p,x=t[s];return s not in locked,-(x[4]-x[3]+1)*(x[8]-x[7]+1),p,s
        locked.add(min(picks,key=key))
    return locked
def light(old,cur,delta,locks):
    f=r=l=len(delta)<=4
    for i in delta:
        a=old[i];b=cur[i]
        if hit(b,'ALLOW')and not(includes(a,b)and a[0]<=b[0]):f=l=r=False
        if hit(a,'DENY')and not(includes(b,a) and b[0]<=a[0]):
            f=False
            if i in locks:l=False
            if not any(i!=j and covers(d,a) and (d[0],j)<(a[0],i)for j,d in enumerate(cur)):r=False
    assert not f or l
    return ('freeze' if f else 'pure','freeze'if f else 'replace' if r else 'pure','lock'if l else 'ckpt','freeze'if f else 'lock'if l else 'ckpt')
def main():
    pop=Path('private/runs.json').read_bytes()
    assert sha256(pop).hexdigest()==json.loads(Path('data/input_check.json').read_bytes())['population_sha256']
    history=json.loads(pop)['cases']
    checks={(int(q['run']),int(q['version']),q['mode']):q for q in readcsv('summary/checks.csv')}
    runs={(int(q['event']),q['mode']):q for q in readcsv('summary/runs.csv')}
    prior={int(q['event']):q for q in readcsv('source/routes.csv')}
    routes=['freeze','replace','lock','hybrid'];rows=[];states=builders=0
    for c in history:
        for mode in modes:
            before=[None]*32;locks=set()
            for v,(op,raw)in enumerate(c['stages']):
                for j,x in enumerate(raw):
                    b=x['box'];assert x['prio']==j+1 and b[:2]==[0,MAX-1]and b[4:6]==[0,65535]and b[8:]==[1]
                table,digest,lcs,lb=build(before,raw,mode)
                q=checks[c['id'],v,mode]
                assert digest==q['layout_sha256']
                states+=1
                if not v:
                    locks=checkpoint(table);before=table
                    continue
                event=c['events'][v-1];delta=[j for j in range(32)if table[j]!=before[j]]
                assert int(q['edits'])==len(delta)and len(delta)>=lb>0
                if mode=='stable':assert len(delta)==lb and q['relabel']=='0'
                types=light(before,table,delta,locks)
                if types[2]=='ckpt':locks=checkpoint(table)
                if mode in ('ordinal','stable'):
                    z=runs[event,mode]
                    assert types==tuple(z[k]for k in routes)and int(z['edits'])==len(delta)
                    builders+=1
                    if mode=='ordinal':assert all(z[k]==prior[event][k]for k in z if k!='mode')
                rows.append(dict(month=c['month'],group=c['identity'],run=c['id'],step=v,event=event,mode=mode,
                        before=sum(v is not None for v in before),after=len(raw),lcs=lcs,minimum=lb,edits=len(delta),
                        **dict(zip(routes,types))))
                before=table
    assert states==len(checks)==33196 and builders==len(runs)==15892 and len(rows)==31784
    write('layout_paths.csv',sorted(rows,key=lambda q:(q['event'],q['mode'])))
    print('Verified states, builder paths, simulated paths:',states,builders,len(rows))
if __name__=='__main__':main()
