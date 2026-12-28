# Test results: Windows Login Attack Detector

Tested 2026-12-28 on logins exported from my own lab (Splunk). Account names were replaced with labels before export.

## Test data

- 2,633 login events, from 2026-12-23 to 2026-12-28: 2,608 successful and 25 failed.
- 2 simulated attacks, both on the test account `decoy`.
- 2,612 normal login events: 2,606 successful and 6 failed.

The expected answer (2 attacks, nothing else) was written down before the tool was run.

## Results

| | Result |
|---|---|
| **Break-ins found** | 2 of 2 |
| **False alarms** | 0 |

| Attack | Failed logins | Successful login | Found? |
|---|---|---|---|
| 27 December | 11 | 13:40:57 | Yes |
| 28 December | 8 | 11:41:11 | Yes |

The tool was built using the 27 December attack. Only the 28 December attack was new to it.

## Limits of this test

- Both attacks were almost the same: same account, same method. Two attacks is a small number.
- There were only 6 normal failed logins, so the test says little about false alarms from people who mistype often.
- Most normal logins are Windows services, not people.

## Problem found and fixed

The password guessing rule listed each account once. It showed `decoy` with 11 failures and did not mention the second round of 8. The break-in rule was not affected.

**Fix (2026-12-28):** each round of guessing now gets its own alert. A new round starts after more than 15 minutes with no failed login on that account. On the same data, the rule now reports both rounds (11 and 8 failures). The break-in results did not change, and there were still no false alarms.

## Known limit: blank account names

Five of the 6 normal failures have no account name in the Windows log (checked in Splunk on 2026-12-28). The tool cannot tell whose logins they were, so:

- It cannot link them to a later successful login, and could miss a break-in.
- It counts all blank names on one computer as one account, so failures from different people could be added together.
