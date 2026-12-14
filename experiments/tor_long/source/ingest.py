"""Offline, fixed-month Tor descriptor ingestion. Writes private working caches only."""
from pathlib import Path
import hashlib, json, re, base64, collections, sys, time, lzma, datetime, functools, gzip, ipaddress, subprocess
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
def sha(b):return hashlib.sha256(b).hexdigest()
def timestamp():return datetime.datetime.now().astimezone().isoformat()
def write(f,item):Path(f).write_text(json.dumps(item, indent=2),encoding='utf8')
@functools.lru_cache(maxsize=24000)
def key(der):return serialization.load_der_public_key(der)
FP=re.compile(br'^(?:opt )?fingerprint (.+)$',re.M)
PUB=re.compile(br'^published (.+)$',re.M)
RT=re.compile(br'^router \S+ (\S+) ',re.M)
RULE=re.compile(br'^((?:accept|reject) [^\n]+)$',re.M)
def assess(b,header):
    # Legacy RSA digest used by CollecTor and the historical reference replay.
    fp=bytes.fromhex(FP.search(b)[1].decode())
    when=PUB.search(b)[1].strip().decode()
    own=RT.search(b)[1].decode()
    der=base64.b64decode(b.split(b'signing-key\n-----BEGIN RSA PUBLIC KEY-----\n',1)[1].split(b'-----END RSA PUBLIC KEY-----',1)[0])
    sig=base64.b64decode(b.split(b'-----BEGIN SIGNATURE-----\n',1)[1].split(b'-----END SIGNATURE-----',1)[0])
    ident=hashlib.sha1(b[b.index(b'router '):b.index(b'router-signature\n')+len(b'router-signature\n')]).digest()
    assert ident.hex()==header[:100].split(b'\0')[0].decode()[-40:], 'archive member'
    assert hashlib.sha1(der).digest()==fp,'key hash'
    assert key(der).recover_data_from_signature(sig,padding.PKCS1v15(),None)==ident,'signature'
    lines=tuple(x.strip().decode('ascii') for x in RULE.findall(b))
    return sha(fp.hex().upper().encode())[:24],when,own,lines
def run(folder,month):
    assert __debug__
    cache=Path('private');cache.mkdir(exist_ok=True)
    f=folder/f'server-descriptors-{month}.tar.xz'
    meta={'month':month,'file':f.name,'bytes':f.stat().st_size,'start':timestamp()}
    with f.open('rb')as s:h=hashlib.file_digest(s,'sha256').hexdigest()
    meta['sha256']=h
    assert h==json.loads(Path('hashes.json').read_text())[month]
    counts=collections.Counter()
    pol={};rows=collections.defaultdict(dict);t=time.time()
    with lzma.open(f)as z:
        while True:
            hdr=z.read(512)
            if hdr==bytes(512):
                assert not any(z.read()),'nonzero tar trailer'
                break
            assert len(hdr)==512 and sum(hdr[:148]+b' '*8+hdr[156:])==int(hdr[148:156].strip(b'\0 '),8)
            n=int(hdr[124:136].strip(b'\0 '),8)
            b=z.read((n+511)//512*512)[:n];assert len(b)==n
            if hdr[156:157] not in (b'\0',b'0'):
                assert hdr[156:157]==b'5';continue
            counts['files']+=1;i=counts['files']
            assert b.startswith(b'@type server-descriptor 1.0\n')
            group,stamp,addr,lines=assess(b,hdr);counts['rsa_verified']+=1
            assert stamp[:7]==month,stamp
            if i%50000==0:print(month,i,round(time.time()-t,1),flush=True)
            if lines not in pol:pol[lines]=len(pol)
            pid=pol[lines]
            row=rows[group]
            if stamp in row:
                if row[stamp] is None or row[stamp][0]!=pid:
                    if row[stamp] is not None:counts['conflict_times']+=1
                    row[stamp]=None
                else:counts['duplicate_time']+=1
            else:row[stamp]=(pid,addr,i,sha(b))
    meta.update(counts);meta.update(identities=len(rows),raw_distinct_policies=len(pol),finish=timestamp())
    with gzip.open(cache/(month+'.json.gz'),'wt',encoding='utf8',compresslevel=1) as out:
        json.dump([list(pol),rows],out,separators=(',',':'))
    write(cache/(month+'.meta.json'),meta)
    print(meta,flush=True)
if __name__=='__main__':
    if len(sys.argv)==3:run(Path(sys.argv[1]),sys.argv[2])
    else:
        children=[subprocess.Popen([sys.executable,'-u',__file__,sys.argv[1],m])for m in json.loads(Path('design.json').read_text())['months']]
        results=[p.wait()for p in children];assert not any(results),results
