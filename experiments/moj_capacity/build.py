# Start in a fresh directory with the released MoJ circuits, Circom 2.2.3 and benchmark Go binaries.
from pathlib import Path as P
import csv, subprocess as sp, os, shutil, hashlib, json
g=P(os.environ["ZKREPO"]); src=g/'experiments/moj'; node=g/'node_modules'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert '2.2.3' in sp.check_output([os.environ['CIRCOM_NATIVE'],'--version'],text=True)
for sub in ('circomlib','circuits'):
 shutil.copytree(g/'circom'/sub,sub,dirs_exist_ok=True)
shutil.copytree(src/'circuits','circuits',dirs_exist_ok=True)
work=P(os.environ['MOJ_WORK'])
for f in ['data/cases.json','data/screen.csv','results/size_diagnostic.csv']:
 P(f).parent.mkdir(exist_ok=True);shutil.copyfile(work/f,f)
assert hashlib.sha256(P("data/cases.json").read_text(encoding="utf-8-sig").strip().encode()).hexdigest()=='f2fa12e50694a76e051fe76ae71998af1962dfefbfed413b5ad80d248f9ad592'
print('Node',sp.check_output(['node','-v'],text=True).strip(),flush=True)
for row in csv.DictReader(open('results/size_diagnostic.csv',encoding='utf-8-sig')):
 k=row['kmax'];nm=row['circuit']+(k if k in ('1','2') else '')
 if nm in ('freeze1','freeze2'): continue
 b=P('build')/nm;b.mkdir(parents=True,exist_ok=True)
 r=b/(nm+'.r1cs')
 orig=os.getenv('REUSE_FIXED_DIR')
 if orig and not nm.endswith(('1','2')) and not (b/'vk.json').exists():
  shutil.copytree(P(orig)/'build'/nm,b,dirs_exist_ok=True)
 if not (b/'vk.json').exists():
  sp.run([os.environ['CIRCOM_NATIVE'],P('circuits')/(nm+'.circom'),'-l','circuits','-l','circomlib','--r1cs','--wasm','--O2','-o',b], check=True)
  assert sha(r)==row['sha256'],(nm,sha(r))
  sp.run([P('benchkey.exe').resolve(),'setup',r,b/'bench.zkey'],check=True)
  sp.run(['node','-r','./threads.cjs',node/'snarkjs/build/cli.cjs','zkey','export','verificationkey',b/'bench.zkey',b/'vk.json'],check=True)
 assert sha(r)==row['sha256'],(nm,sha(r))
 print('tested',nm,row['constraints'],sha(r),flush=True)
print("DONE")
