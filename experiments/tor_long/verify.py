"""Integrity and arithmetic checks. For cryptographic pairing verification run the separate Go checker."""
import zipfile,hashlib,tempfile,subprocess,os,sys
from short import *
assert __debug__
base=Path.cwd().resolve()
def digest(q):
 with open(q,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
if Path('MANIFEST.json').exists():
 m=load('MANIFEST.json')
 for name,expected in m.items():
  assert (base/name).resolve().is_relative_to(base) and digest(name)==expected,name
 print(len(m),'file digests matched')
for row in load('preflight.json'):
 if row['File']=='cases.json':assert row['Hash'].lower()==load('design_long.json')['cases_sha256']
 else:assert digest(row['File'])==row['Hash'].lower()
with zipfile.ZipFile('prior/ACL_Stable_Slots_Evidence.zip') as z:
 old=json.loads(z.read('MANIFEST.json'))
 for p in Path('prior').glob('*'):
  if p.suffix=='.zip':continue
  name={'raw.jsonl':'evidence/raw.jsonl','audit.log':'audit.log','pairing.log':'pairing.log','selection.csv':'source/selection.csv'}.get(p.name,'summary/'+p.name)
  assert digest(p)==old[name]==hashlib.sha256(z.read(name)).hexdigest()
 for p in ['summary/runs.csv','summary/layout_paths.csv','core.cjs','layout.cjs','threads.cjs','data/input_check.json','data/build_digests.json','environment.json','hashes.json']:
  assert digest(p)==old[p]==hashlib.sha256(z.read(p)).hexdigest()
proofs=set();roots={};labels=Counter();i=0
for r in map(json.loads,Path('evidence/raw.jsonl').read_bytes().splitlines()):
 p=Path('evidence')/r['type']/('step_{}_{}_{}_{}.json'.format(r['case'],r['trial'],r['order'],r['ver']))
 q=load(p)
 for key in ['case','method','mode','trial','ver','clock','type']:assert r[key]==q[key]
 x=q['publicSignals'];vk=load(p.with_name('vk.json')); assert len(x)==vk['nPublic']
 assert int(x[0])==970000+r['case']==int(q['snapshot']['scope'])
 assert q['snapshot']['cfg']==r['cfg']==roots.setdefault((r['case'],r['ver']),r['cfg'])
 assert q['snapshot']['signature_b64'] and len(q['digest'])==64
 proofs.add(hashlib.sha256(json.dumps(q['proof'],sort_keys=True).encode()).digest())
 labels[r['type']]+=1;i+=1
assert len(proofs)==i==len(list(Path('evidence').glob('*/step_*.json')))==2970
assert len(roots)==198
a=load('evidence/anchor_checks.json')
assert a['steps']==a['distinct_proofs']==a['valid_envelopes']==i
assert a['complete_chains']==90 and a['unique_group_version_pairs']==198
assert a['locked_updates_checked']==labels['lock']
assert '2970 Groth16 BN254 proofs verified, 2970 modified scope IDs rejected.' in Path('pairing.log').read_text(encoding='utf-8-sig')
print('New evidence:',i,'distinct proof objects and',len(roots),'group-version commitments',dict(labels))
with tempfile.TemporaryDirectory(dir='.') as temp:
 for script in ['short.py','long.py']:
  subprocess.run([sys.executable,script,temp],check=True)
 files=list(Path(temp).glob('*.csv'))
 for p in files:
  assert table(p)==table(Path('summary')/p.name),p.name
 print(len(files),'recomputed CSV files matched.')
print('Integrity checks passed. For independent cryptographic verification see README.md.')
