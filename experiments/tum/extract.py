"""Deterministic, fail-closed NEW IPv4 TCP SYN / UDP projection at TUM filter_N chain entry.
Run from working directory, python -B extract.py path/to/net-network
"""
import csv,json,hashlib,ipaddress,re,sys,collections,itertools,subprocess
from pathlib import Path
REV="0fb55c5258a2966eb2f818471def853b43356ebb"
SUB="configs_chair_for_Network_Architectures_and_Services"
FIXED=[(1,22),(1,25),(1,80),(1,443),(1,445),(1,3389),(2,53),(2,123)]
def sha(b): return hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True)
def writecsv(fn,rows):
 with open(fn,'w',encoding='utf-8',newline='') as g:
  w=csv.DictWriter(g,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def ip(x):
 u=ipaddress.IPv4Network(x)
 return (int(u.network_address),int(u.broadcast_address))
def parse(chain,rows):
 assert rows and rows[-1]=='-A '+chain+' -j filter_DEFAULT'
 rules=[];stats=collections.Counter()
 for ix,line in enumerate(rows[:-1],1):
  tok=line.split()[2:];d={};modules=[]
  while tok:
   z=tok.pop(0)
   if z=='-m': modules.append(tok.pop(0));continue
   assert z in ('-s','-d','-p','--state','--dport','--dports','--tcp-flags','-j','--reject-with','--set','--rsource','--name') and z not in d,(ix,z)
   d[z]=[tok.pop(0) for _ in range(0 if z in ('--set','--rsource') else 2 if z=='--tcp-flags' else 1)]
  assert set(modules)<=set('state multiport tcp udp sctp recent'.split())
  if 'recent' in modules:
   assert '--set' in d and '-j' not in d
   stats['side_effect']+=1;continue
  target=d['-j'][0];assert target in ('ACCEPT','REJECT','DROP')
  proto=d.get('-p',['any'])[0]
  if proto not in ('tcp','udp','any'):
   assert proto in ('gre','esp','sctp')
   stats['other_l4']+=1;continue
  assert d.get('--state',['NEW'])==['NEW']
  if '--tcp-flags' in d: assert proto=='tcp' and d['--tcp-flags']==['FIN,SYN,RST,ACK','SYN']
  assert not ('--dport' in d and '--dports' in d)
  ports=d.get('--dport',d.get('--dports',['0:65535']))[0].split(',')
  stats['l4_rules']+=1
  for token in ports:
   if token=='60000:29' and '--dport' in d and proto=='udp':
    stats['empty_interval']+=1;continue
   vs=list(map(int,token.split(':')));assert 1<=len(vs)<=2 and 0<=vs[0]<=vs[-1]<=65535
   box=[*ip(d.get('-s',['0.0.0.0/0'])[0]),*ip(d.get('-d',['0.0.0.0/0'])[0]),0,65535,vs[0],vs[-1],{'tcp':1,'udp':2,'any':3}[proto]]
   rules.append(dict(prio=len(rules)+1,action='ALLOW' if target=='ACCEPT' else 'DENY',box=box))
 return rules,stats
def meet(a,b):
 c=[z for i in [0,2,4,6] for z in (max(a[i],b[i]),min(a[i+1],b[i+1]))]+[a[8]&b[8]]
 return c if c[-1] and all(c[i]<=c[i+1] for i in [0,2,4,6]) else None
def hull(a,b):
 return [z for i in [0,2,4,6] for z in (min(a[i],b[i]),max(a[i+1],b[i+1]))]+[a[8]|b[8]]
def policies(rules):
 seen=set();p=[]
 def add(fam,box,name=None):
  if box is None or tuple(box) in seen:return
  seen.add(tuple(box));p.append(dict(id=name or f'{fam}-{len(p)+1:04}',family=fam,boxes=[box]))
 for m,port in FIXED:add('fixed',[0,2**32-1,0,2**32-1,0,65535,port,port,m],('TCP' if m==1 else 'UDP')+str(port))
 denies=[r['box'] for r in rules if r['action']=='DENY']
 for a in denies:add('deny',a)
 for a,b in itertools.combinations(denies,2):add('hull',hull(a,b))
 for i,r in enumerate(rules):
  if r['action']!='ALLOW':continue
  xs=[meet(r['box'],x['box']) for x in rules[:i] if x['action']=='DENY'];xs=[x for x in xs if x]
  for x in xs:add('intersection',x)
  for x,y in itertools.combinations(xs,2):add('intersection_hull',hull(x,y))
 return p
def main():
 repo=Path(sys.argv[1]);td=repo/SUB
 fs=[td/'iptables_20.10.2013',td/'iptables_25.07.2014',*sorted(td.glob('iptables-save-*'))]
 assert len(fs)==10
 tables=[];manifest=[];inventory=[]
 for i,f in enumerate(fs,1):
  content=subprocess.check_output(['git','-C',str(repo),'show',REV+':'+SUB+'/'+f.name])
  assert f.read_bytes().replace(b'\r\n',b'\n')==content.replace(b'\r\n',b'\n')
  lines=content.decode('utf-8').split('*filter\n');assert len(lines)==2
  lines=[x for x in lines[-1].split('COMMIT')[0].splitlines() if x.startswith('-A ')]
  assert [x.split(' ',2)[2] for x in lines if x.startswith('-A filter_DEFAULT ')]==['-p icmp -j ACCEPT','-m limit --limit 100/min -j REJECT --reject-with icmp-port-unreachable','-j DROP']
  cs=sorted({x.split()[-1] for x in lines if re.match(r'^-A FORWARD .*?-j filter_\d+$',x)},key=lambda x:int(x[7:]))
  sid=f'S{i:02}';manifest.append(dict(snapshot=sid,name=f.name,sha256=sha(content),raw_all_filter_table=len(lines),chains=len(cs)))
  for chain in cs:
   raw=[x for x in lines if x.startswith('-A '+chain+' ')]
   cut=raw.index('-A '+chain+' -j filter_DEFAULT')+1
   rr,st=parse(chain,raw[:cut]);ident=sid+'_'+chain
   row=dict(id=ident,source=f.name,chain=chain,raw=len(raw),new_ipv4=st['l4_rules'],other_l4=st['other_l4'],nonterminal=st['side_effect'],default_call=1,empty_interval=st["empty_interval"],unreachable_tail=len(raw)-cut,n=len(rr),deny=sum(r['action']=='DENY' for r in rr),sha256=sha(js(rr).encode()))
   assert row['raw']==row['new_ipv4']+row['other_l4']+row['nonterminal']+1+row['unreachable_tail']
   inventory.append(row);tables.append(dict(id=ident,source=f.name,chain=chain,rules=rr,policies=policies(rr)))
 writecsv('source.csv',manifest);writecsv('inventory.csv',inventory)
 Path('tables.json').write_text(js(tables),encoding='utf-8')
 print(len(tables),len(set(x['sha256'] for x in inventory)),sum(x['n']>0 for x in inventory))
 print([(t['id'],len(t['rules']),len(t['policies'])) for t in tables if t['id'].startswith('S10_')])
 print(collections.Counter(x['family'] for t in tables for x in t['policies']))
if __name__=='__main__':main()
