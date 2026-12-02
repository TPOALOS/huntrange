# Changelog

## 0.2.0

- Four scenarios: Every file is locked (ransomware), The key in the repository (leaked cloud key), The fan that never stops (cryptocurrency miner) and The colleague far away (no compromise).
- A fourth log, `cloud.jsonl`: the audit trail of a cloud account, with its own ordinary activity.
- Cases from 0.1.0 keep their questions, answers and other logs; they gain the cloud log.

## 0.1.0

First version.

- Seven scenarios, generated from a seed into auth.log, access.log and process.jsonl, at three levels of background activity.
- Graded questions with hints, partial credit and a solution with a timeline and ATT&CK techniques.
- Detection rules graded on three unseen days and two ordinary days.
- Browser version that only listens on this computer, and a command line version.
