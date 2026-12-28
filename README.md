# Windows Login Attack Detector

This is a small Python tool that looks for password attacks in Windows login events. It reads logins exported from Splunk, explains each alert in plain English, and drafts an incident report for a person to finish.

I made it as the next step after my [SOC home lab](https://github.com/thechintann/soc-home-lab), where I ran a password attack on my own virtual machine and found it in Splunk.

## What it looks for

| Alert | When it appears |
|---|---|
| **Possible break-in** (high) | 5 or more failed logins on one account in the 15 minutes before a successful one |
| **Password guessing** (medium) | 5 or more failed logins on one account within 15 minutes, even if none worked |

Both are mapped to MITRE ATT&CK T1110 (Brute Force).

One wrong password is normal. Many wrong passwords and then a login that works is worth checking.

## Try it

You need Python 3.11 or newer. I tested it on 3.13. There is nothing else to install.

```
python detector.py
```

This reads the [sample logins](sample-data/sample-logins.csv), which are made up. This is one of the alerts you'll see:

```
[HIGH] Possible break-in: bob
  What happened: 8 failed logins, then a successful login at 2026-01-07 21:18:12.
  Why it matters: someone may have guessed the password and got in.
  What to do: ask the account owner if it was them. If not, reset the
              password and check what the account did after the login.
  MITRE ATT&CK: T1110 Brute Force
```

It also saves a draft report in a `reports` folder. The draft has the timeline and evidence filled in. The verdict is left as a TODO, because a person has to decide that. The tool never replaces a report that already exists, so your edits are safe.

## Use your own logs

Run this search in Splunk and export the results as CSV:

```spl
index=main source="WinEventLog:Security" EventCode IN (4624,4625)
| eval Target_Account=mvindex(Account_Name,-1)
| sort 0 _time
| table _time EventCode Target_Account Logon_Type Sub_Status Source_Network_Address
```

Then give the file to the tool:

```
python detector.py my-logins.csv
```

The export contains real account names, so keep it private.

## How well it worked

I tested it on 2,633 logins from my own lab. It found both of my simulated attacks and raised no false alarms.

That's a small test. The two attacks were almost the same, and I had already used one of them to build the tool. There were also only 6 normal failed logins, so I can't say much about false alarms yet. The details are in [my test results](TEST-RESULTS.md).

## A problem the test found

The first version listed each account only once. When the same account was attacked on two days, the second round of guessing was hidden. Now each round gets its own alert.

## What it can miss

- **Slow guessing**, such as one try an hour.
- **One password tried on many accounts**, because it counts failures for each account separately.
- **Failed logins with no account name.** Windows left the name blank on 5 of my 6 normal failures, so the tool can't connect them to a later login.

## How I worked

I ran the attacks in my lab, exported the logs from Splunk and checked the results.
