"""Recheck the previous crossover and test the fixed route-cost model on short histories. No external packages."""
from pathlib import Path
from collections import Counter,defaultdict
from statistics import median as med,mean
import csv,sys,json,math
assert __debug__
out=Path(sys.argv[1]) if len(sys.argv)>1 else Path('summary')
out.mkdir(exist_ok=True)
def save(name,rows):
 with (out/(name+'.csv')).open('w',encoding='utf-8',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader()
  for row in rows:w.writerow({k:round(v,6) if type(v)==float else v for k,v in row.items()})
def table(f):return list(csv.DictReader(open(f,encoding='utf-8-sig',newline='')))
def load(f):return json.loads(Path(f).read_bytes())
def report(row):print(json.dumps(row))
def code(f,l):
 return {('pure','ckpt'):'F',('pure','lock'):'A',('freeze','lock'):'L'}[f,l]
def fit(obs):
 return {k:med(x) for k,x in obs.items()}
def test(model,seq,y):
 pred=model['I']+sum(model[k] for k in seq)
 model_ok=(pred>0)==(y>0);easy_ok=('A' in seq)==(y>0)
 return dict(observed_ms=y,estimated_ms=pred,abs_error_ms=abs(y-pred),model_correct=int(model_ok),rule_correct=int(easy_ok),model_regret_ms=0 if model_ok else abs(y),rule_regret_ms=0 if easy_ok else abs(y))
def metrics(rs):
 return dict(n=len(rs),mae_ms=mean(r['abs_error_ms'] for r in rs),correct=sum(r['model_correct'] for r in rs),rule_correct=sum(r['rule_correct'] for r in rs),mean_regret_ms=mean(r['model_regret_ms'] for r in rs),mean_rule_regret_ms=mean(r['rule_regret_ms'] for r in rs))
def main():
 orig=load('prior/trials.json')
 cases={c['id']:c for c in orig['cases']}
 rec={(r['case'],r['trial'],r['mode'],r['method'],r['ver']):r for r in map(json.loads,Path('prior/raw.jsonl').read_bytes().splitlines())}
 assert len(rec)==6336==orig['scheduled']
 ref={(int(r['case']),r['mode'],int(r['step'])):r for r in table('prior/timed_paths.csv')}
 M=['ordinal','stable']; T=[1,2,3]
 groups=defaultdict(list)
 codes={}
 def get(i,t,m,v):
  return [rec[i,t,m,a,v] for a in ['Freeze','Lock']]
 for i,c in cases.items():
  for m in M:
   seq='';assert len(c['events']) in (1,4)
   for v in range(len(c['events'])+1):
    for t in T:
     f,l=get(i,t,m,v);assert f['cfg']==l['cfg']
     if v:
      path=ref[i,m,v]
      assert (path['freeze'],path['lock'])==(f['type'],l['type'])
      k=code(f['type'],l['type'])
     else:k='I'
     if c['month']=='2024-01' and m=='stable':groups[k].append(f['total_ms']-l['total_ms'])
    if v:seq+=k
   codes[i,m]=seq
 rates=fit(groups)
 save('short_calibration',[dict(step=k,paired_steps=len(groups[k]),median_ms=rates[k])for k in 'ILAF'])
 train_ids={c['identity']for c in cases.values()if c['month']=='2024-01'}
 results=[];tests=[];summ=[]
 for co,n in [('first',1),('four',4)]:
  ids=[i for i,c in cases.items() if co in c['cohorts']]
  assert len(ids)==90
  for m in M:
   deltas=[];pcts=[];codeset=[]
   for i in ids:
    c=cases[i];seq=codes[i,m][:n]
    dif=[];pct=[]
    for t in T:
     pair=[get(i,t,m,v) for v in range(n+1)]
     a,b=[sum(r[j]['total_ms'] for r in pair) for j in (0,1)]
     dif.append(a-b);pct.append(100*(a-b)/a)
    d=med(dif);deltas.append(d);pcts.append(med(pct));codeset.append(seq)
    if c['month']!='2024-01' and m=='stable':
     tests.append(dict(cohort=co,case=i,month=c['month'],identity=c['identity'],seen_in_training=int(c['identity'] in train_ids),code=seq,**test(rates,seq,d)))
   refrow=next(r for r in table('prior/pairs.csv') if r['cohort']==co and r['month']=='all' and r['A']==m+'/Freeze' and r['B']==m+'/Lock' and r['measure']=='total')
   assert abs(med(deltas)-float(refrow['paired_ms']))<1e-5
   assert abs(med(pcts)-float(refrow['paired_pct']))<1e-5
   counts=Counter(''.join(codeset))
   results.append(dict(cohort=co,layout=m,n=len(ids),n_identities=len({cases[i]['identity']for i in ids}),paired_ms=med(deltas),paired_pct=med(pcts),lock_wins=sum(d>0 for d in deltas),freeze_full=counts['F']+counts['A'],lock_full=counts['F'],common_light=counts['L'],avoided=counts['A'],LLAA=codeset.count('LLAA')))
  for flag in [False,True]:
   sub=[r for r in tests if r['cohort']==co and (not flag or not r['seen_in_training'])]
   summ.append(dict(cohort=co,scope='unseen_identities' if flag else 'all',identities=len(set(r['identity']for r in sub)),**metrics(sub)))
 save('short_model',tests);save('short_performance',summ);save('crossover',results)
 print('Crossover reproduced. Jan 2024 calibration samples:',{k:len(g)for k,g in groups.items()})
 print('Short estimates',rates)
 for v in summ:report(v)
if __name__=='__main__':main()
