# Suspicious attachment • Did the file cause the connection?

**Decision — Escalate for endpoint review.** A payroll lure reached the user six minutes after a suspicious remote login. The email cannot explain that earlier login. Later activity on the same workstation warrants investigation, but these records do not tie the connection to a particular process.

Synthetic case · 10 December 2026 · UTC · [Message](M02.eml) · [Windows events](events.csv) · [Packet capture](attachment.pcap) · [Extracted evidence](findings.txt)

## Timeline for FIN07

The lab assigns `anita` to FIN07 at `10.0.0.7`. The gateway delivery time is supplied separately from the sender's Date header.

| Time | Evidence | What it establishes |
| --- | --- | --- |
| 08:55:00 | R6 · 4624 | A remote interactive sign-in succeeds after five failures. [Authentication case](https://github.com/jayakrishnareddysatyavolu/soc-splunk-alert-triage). |
| 09:01:00 | M02 · gateway | The user receives `SalaryUpdate.txt` with a request for bank details. [Email review](https://github.com/jayakrishnareddysatyavolu/soc-phishing-triage). |
| 09:03:10 | P1 · 4688 | Explorer starts Notepad with the same filename. P2 is on FIN08 and belongs to another user. |
| 09:03:15 | Frames 1–2 | FIN07 queries `update.payroll-help.test` and receives `203.0.113.17`. |
| 09:03:16 | Frames 3–5 | FIN07 completes a TCP handshake to port 443 at that address. The capture ends before application data. |

## File review

The training attachment contains harmless text. Its SHA-256 is `081b6be114e8f0745d6a91248d51d7529e1682210e8434a3239def2fdad2a354`. A matching filename on the workstation does not establish that the bytes are identical.

## Reproduce

With Python 3.10+ and TShark installed, run `python3 correlate.py`. The [script](correlate.py) decodes the inert text in memory, computes the digest, selects relevant CSV rows and prints the five packets. In Wireshark use `ip.addr == 10.0.0.7 && (dns || tcp)` and display times in UTC.

## L2 handoff

Preserve the message and the endpoint file. Compare hashes, then request endpoint network telemetry with a process ID, start time and connection tuple for the 09:03:16 session. Check whether the user replied. Investigate R6 separately until session evidence connects it to later activity. There is no proof of malware execution or data loss here.
