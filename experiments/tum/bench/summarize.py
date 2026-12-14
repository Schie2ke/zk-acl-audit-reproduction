"""Rebuild paired and component tables, excluding initialization and warm-ups.
Run from the benchmark folder. With --check, compare in memory with archived CSVs.
"""
import json,csv,sys,io,hashlib,statistics,math
from pathlib import Path
median=statistics.median
def read(p):return json.loads(Path(p).read_text(encoding='utf8'))
def save(name,rows):
 out=io.StringIO(newline='')
 w=csv.DictWriter(out,fieldnames=rows[0].keys(),lineterminator='\n')
 w.writeheader();w.writerows(rows);s=out.getvalue().encode('utf8')
 p=Path(name)
 if '--check' in sys.argv:
  if p.read_bytes()!=s:raise ValueError(name+' differs from archived table')
 else:p.write_bytes(s)
def check(test):
 if not test:raise ValueError('evidence consistency check failed')
methods=['pure','freeze','lock']
times=['witness_ms','prove_ms','verify_ms','crypto_ms']
allrows=[];pairs=[];summ=[];details=[];separate=[]
for c in read('plan.json'):
 t=c['tag'];N=c['N']
 base={k:c[k] for k in ('id','N','active','slot','risks_before','risks_after','locks','edited_risk_after')}
 trials={}
 for k in ['pure','ckpt','freeze','lock']:
  d=Path('proofs')/(k+'_'+str(N));info=read(d/'meta.json')
  for path in sorted(d.glob('step_'+t+'_*.json')):
   z=read(path);v=z['ver'];r=z['trial']
   check(z['k']==k and z['id']==c['id'] and z['N']==N and z['constraints']==info['constraints'])
   check(z['digest']==c['digests'][k+str(v)])
   s=z['publicSignals']
   check(s[0]==str(c['scopeId']) and s[-1]==c['policy'])
   check(s[1:3]==[str(v),c['snapshots'][v]['cfg']] if k in ('pure','ckpt') else s[1:4]==['0','1',c['snapshots'][0]['cfg']] and s[-2]==c['snapshots'][1]['cfg'])
   if k in ('ckpt','lock'): check(s[-2 if k=='ckpt' else -3]==c['aux'])
   check(all(math.isfinite(z[x]) and z[x]>0 for x in times))
   check(z['crypto_ms']==z['witness_ms']+z['prove_ms']+z['verify_ms'])
   row={**base,**{x:z[x] for x in ['phase','trial','order','k','constraints']+times+['digest','time']}}
   if z['phase']!='update':
    separate.append(row);continue
   check(v==1 and 1<=r<=3 and k in methods and (k,r) not in trials)
   check(z['order']==(methods.index(k)-(r-1))%3+1)
   allrows.append(row);trials[k,r]=z
 check(len(trials)==9)
 local=[]
 for r in [1,2,3]:
  ts={k:trials[k,r]['crypto_ms'] for k in methods}
  row={**base,'trial':r,**{k+'_ms':ts[k] for k in methods},
       'pure_over_freeze':ts['pure']/ts['freeze'],'pure_over_lock':ts['pure']/ts['lock'],
       'lock_minus_freeze_ms':ts['lock']-ts['freeze']}
  local.append(row);pairs.append(row)
 fields=['pure_ms','freeze_ms','lock_ms','pure_over_freeze','pure_over_lock','lock_minus_freeze_ms']
 line={**base,**{f:median(u[f] for u in local) for f in fields}}
 summ.append(line);print(' '.join(str(line[k]) if k=='id' else str(round(line[k],3)) for k in ['id']+fields))
 for k in methods:
  ts=[trials[k,r] for r in [1,2,3]]
  row={**base,'k':k,'constraints':ts[0]['constraints']}
  for metric in times:
   series=[q[metric] for q in ts];row[metric]=median(series);row[metric+'_min']=min(series);row[metric+'_max']=max(series)
  details.append(row)
check(len(allrows)==len(summ)*9 and len(separate)==len(summ)*5)
check(len(allrows)+len(separate)==len(list(Path('proofs').glob('*/step_*.json'))))
for name,rows in [('update.csv',allrows),('paired.csv',pairs),('summary.csv',summ),('components.csv',details),('excluded.csv',separate)]:save(name,rows)
print('Validated',len(summ),'cases,',len(allrows),'updates, and',len(separate),'separate initialization/warm-up records.')
