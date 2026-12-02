# huntrange

![python](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Practise being the defender.** huntrange makes up a day at a small company, hides an incident in the logs (or hides that there was none),
and asks you what happened. Then you write a detection rule, and the rule is graded on **days you have not seen**: three other days of the
same kind of incident and two ordinary days. A rule that names the attacker's address finds nothing there.

```bash
git clone https://github.com/TPOALOS/huntrange && cd huntrange
python3 -m huntrange serve          # open http://127.0.0.1:8765/
```

Pure Python standard library, no accounts, no network, nothing to set up.

## Scenarios

| Scenario | Difficulty | Starter rules score |
|---|---|---|
| The guessed password | 1 | 88 |
| The fan that never stops | 2 | 25 |
| Too many alarms | 2 | 84 |
| Low and slow | 2 | 11 |
| Something in the uploads | 2 | 61 |
| The colleague far away | 3 | 0 |
| The last week at work | 3 | 26 |
| The key in the repository | 3 | 0 |
| Every file is locked | 3 | 21 |
| A helpful install script | 3 | 77 |
| From the website to the database | 4 | 42 |

The last column is what the 42 starter rules of [detectlite](https://github.com/TPOALOS/detectlite) get (seed 7, normal level). Beat them. They
have no rules for the cloud log, so the two cloud scenarios start at 0.

Every new case has other people, addresses, times and file names, so a scenario can be played again. `easy`, `normal` and `hard` set the
amount of ordinary activity: mistyped passwords, maintenance, backups, bots and the company's own scanner are all in there.

## On the command line

```bash
python3 -m huntrange list
python3 -m huntrange new webshell --level hard -o case1     # writes case1/logs, case1/briefing.md
python3 -m huntrange show case1
python3 -m huntrange answer case1 ip 203.0.113.7
python3 -m huntrange hint case1 shell
python3 -m huntrange rules case1 my-rules.yml               # without a file: the starter rules
python3 -m huntrange solution case1
```

Each case has `auth.log`, `access.log`, `process.jsonl` and `cloud.jsonl`. In rules, `cloud.jsonl` is `logsource: {product: cloud}` with the
fields `User`, `SourceIp`, `Action`, `Target`, `Mfa`, `Result` and `UserAgent`.

The logs are plain files, so `grep`, `awk` or your own tools work too. The same scenario, seed and level always give the same case.

## Points

- A wrong answer costs a quarter of a question's points, a hint a third. After the solution is shown, open questions are worth nothing. Times may be off by two minutes.
- Rules: `score = 100 x detection x precision`. Detection is the weighted share of attack steps with at least one alert, averaged over the unseen days. Precision is the share of all alerts, ordinary days included, that point at an attack line.
- Rules use the Sigma subset of detectlite (a copy is included): selections, modifiers, `count() by` with a timeframe, and sequences. The fields are in its [README](https://github.com/TPOALOS/detectlite#inputs-and-fields).

## Limits

- The logs are invented. They follow real formats, but a real network is messier, and beating a scenario does not prove a rule works in production.
- Precision counts alerts, so a rule that fires on every line of a noisy attack dilutes its own false alarms. Compare rules by the number of false alerts as well.
- Answers follow from the seed and this code. Anyone who reads the source can look them up; there is no way to cheat-proof an offline game.
- Nothing here attacks anything. Only log lines are written, with addresses reserved for documentation.

## Safety of the browser version

The server listens on 127.0.0.1 only, refuses other host names (DNS rebinding) and requests from other sites, and sends a strict content
security policy. Progress is one JSON file in `~/.huntrange`.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
