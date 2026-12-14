from pathlib import Path
import hashlib
records=Path('SHA256SUMS').read_text(encoding='utf-8').splitlines()
for record in records:
 digest,name=record.split('  ',1)
 if hashlib.sha256(Path(name).read_bytes()).hexdigest()!=digest:
  raise ValueError('File mismatch '+name)
print(len(records),'files verified.')
