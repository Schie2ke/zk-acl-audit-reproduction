"""Check whether the tested destination boxes fit a direct FORWARD dispatch prefix.
This is a necessary scope check only. It does not model the full FORWARD path.
"""
from extract import *
def inside(t,box):
 return any(lo<=box[2] and hi>=box[3] for lo,hi in byid[t])
def main():
 td=Path(sys.argv[1])/SUB
 source={s['snapshot']:s['name'] for s in csv.DictReader(open('source.csv'))}
 inv={s['id']:s for s in csv.DictReader(open('inventory.csv'))}
 tables=json.load(open('tables.json'));ts={x['id']:x for x in tables}
 for sid,f in source.items():
  for line in (td/f).read_text(encoding='utf8').splitlines():
   match=re.fullmatch(r'-A FORWARD (.*)-j (filter_\d+)',line)
   if match:
    c=sid+'_'+match[2];t=match[1].split()
    byid[c].append(ip(t[t.index('-d')+1] if '-d' in t else '0.0.0.0/0'))
 assert set(byid)==set(inv)
 sel=list(csv.DictReader(open('selection.csv')))
 checks=[]
 for item,row in zip(json.load(open('bench_cases.json')),sel,strict=True):
  acl=row['acl'];r=inv[acl];rr=ts[acl]['rules'];assert item['rules']==rr
  hits=sum(inside(acl,b) for b in item['boxes'])
  uniq=len({(r['action'],tuple(r['box'])) for r in rr})
  checks.append(dict(case=item['id'],raw=int(r['raw']),ipv4=int(r['new_ipv4']),expanded=len(rr),different_matches_and_actions=uniq,
             tested=len(item['boxes']),in_prefix=hits,denies=r['deny']))
 writecsv('dispatch.csv',checks)
 extra={}
 for name,subset in [('cov/results',tables),('grid',json.load(open('grid/candidates.json')))]:
  pp={(t['id'],p['id']):p['boxes'][0] for t in subset for p in t['policies']}
  raw=[r for r in csv.DictReader(open(name+'/unique.csv')) if r['status']=='safe_with_risk']
  for b in ['0','1']:
   group=[r for r in raw if r['min_success_b']==b]
   extra[name+' depth'+b]=dict(eligible=len(group),in_dispatch=sum(inside(r['table'],pp[r['table'],r['policy']]) for r in group))
 Path('dispatch_summary.json').write_text(json.dumps(extra,indent=2))
 print(extra)
byid=collections.defaultdict(list)
if __name__=='__main__':main()
