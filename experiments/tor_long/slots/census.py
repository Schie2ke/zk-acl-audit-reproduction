from pathlib import Path
import subprocess,json,sys,csv
assert __debug__
n=int(sys.argv[1]) if len(sys.argv)>1 else 5
ps=[subprocess.Popen(['node','enumerate.cjs',str(i),str(n)]) for i in range(n)]
assert not any([p.wait() for p in ps])
parts=[json.loads(Path(f'private/census{i}.json').read_bytes()) for i in range(n)]
for name,header,count in [('runs','run step event mode edits freeze replace lock hybrid F_reason R_reason L_reason H_reason',7946*2),('checks','run version mode edits relabel layout_sha256',(7946+353)*4)]:
    vals=sorted([v for part in parts for v in part[name]])
    assert len(vals)==count
    with open('summary/'+name+'.csv','w',newline='',encoding='utf-8-sig') as f:
        wr=csv.writer(f);wr.writerow(header.split());wr.writerows(vals)
    print(name,len(vals))
