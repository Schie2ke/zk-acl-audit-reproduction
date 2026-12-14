"""Regenerate the separate, unmodified input FULL-PURE timings from this directory."""
import json,csv,pathlib,io,sys,math,statistics,hashlib
Path=pathlib.Path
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
times=['witness_ms','prove_ms','verify_ms','crypto_ms']
allrows=[];summ=[];separate=[];unique=set()
for c in read('../plan.json'):
 t=c['tag'];N=c['N'];d=Path('proofs')/('pure_'+str(N));info=read(d/'meta.json')
 base={k:c[k] for k in ('id','N','active','risks_before')}
 base.update(constraints=info['constraints'],domain=2**info['power'],method='FULL-PURE')
 trials=[]
 for r in range(4):
  z=read(d/('step_'+t+'_0_'+str(r)+'.json'))
  check(z['k']=='pure' and z['id']==c['id'] and z['N']==N and z['constraints']==info['constraints'])
  check(z['trial']==r and z['ver']==0 and z['digest']==c['digests']['pure0'])
  check(z['publicSignals']==[str(c['scopeId']),'0',c['snapshots'][0]['cfg'],c['policy']])
  check(all(math.isfinite(z[x]) and z[x]>0 for x in times))
  check(z['crypto_ms']==z['witness_ms']+z['prove_ms']+z['verify_ms'])
  check(z['phase']==('static' if r else 'warmup'))
  key=hashlib.sha256(json.dumps(z['proof'],sort_keys=True).encode()).digest();check(key not in unique);unique.add(key)
  row={**base,**{x:z[x] for x in ['phase','trial','order']+times+['digest','time']}}
  if r==0:separate.append(row)
  else:allrows.append(row);trials.append(row)
 line=base.copy()
 for metric in times:
  series=[q[metric] for q in trials]
  line[metric]=statistics.median(series);line[metric+'_min']=min(series);line[metric+'_max']=max(series)
 summ.append(line);print(c['id'],*[round(line[k],3) for k in times])
check(len(allrows)==len(summ)*3 and len(separate)==len(summ))
check(len(allrows)+len(separate)==len(list(Path('proofs').glob('*/step_*.json'))))
for name,rows in [('static.csv',allrows),('summary.csv',summ),('warmup.csv',separate)]:save(name,rows)
print('Validated',len(summ),'static cases,',len(allrows),'measured records,',len(separate),'warm-ups.')
