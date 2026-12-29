"""Build an offline timeline from one message, CSV events and a small PCAP."""
import csv
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path
from shutil import which
import subprocess
import sys

root = Path(__file__).resolve().parent
msg = BytesParser(policy=policy.default).parsebytes((root / 'M02.eml').read_bytes())
part, = msg.iter_attachments()
name = part.get_filename()
print(name, 'SHA-256', sha256(part.get_payload(decode=True)).hexdigest())
print('Message date:', parsedate_to_datetime(msg['Date']), 'To:', msg['To'])
# The gateway delivery and asset mapping are supplied by the exercise.
print('Gateway: 09:01:00 UTC | anita -> FIN07 -> 10.0.0.7')
with (root / 'events.csv').open(newline='') as f:
    for row in sorted(csv.DictReader(f), key=lambda r: r['utc']):
        if row['host'] == 'FIN07' and row['account'] == 'anita':
            if row['event'] == '4624' or (row['event'] == '4688' and name in row['detail']):
                print(row['utc'], row['id'], row['event'], row['detail'])
tshark = which('tshark') or '/Applications/Wireshark.app/Contents/MacOS/tshark'
sys.stdout.flush()
subprocess.run([tshark, '-n', '-r', str(root / 'attachment.pcap'), '-t', 'ud',
                '-Y', 'ip.addr == 10.0.0.7 && (dns || tcp)'], check=True)
