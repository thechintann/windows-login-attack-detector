"""Windows Login Attack Detector - pieces 1 to 8.

Piece 1: read the events and count them.
Piece 2: group the failed logins by account.
Piece 3: find many failed logins followed by a success.
Piece 4: only count failures close together in time.
Piece 5: find password guessing, even without a success.
Piece 6: explain each alert in plain English, with its MITRE ATT&CK technique.
Piece 7: draft an incident report for each possible break-in.
Piece 8: choose which file to read. Without one, it reads made-up sample data.
"""

import csv
import sys
from datetime import datetime, timedelta
from pathlib import Path

SAMPLE_FILE = Path(__file__).parent / "sample-data" / "sample-logins.csv"
REPORT_FOLDER = Path(__file__).parent / "reports"

FAILED_LOGIN = "4625"
SUCCESSFUL_LOGIN = "4624"

# Same limits as my Splunk alert
MIN_FAILURES = 5
WINDOW_MINUTES = 15
TIME_WINDOW = timedelta(minutes=WINDOW_MINUTES)

MITRE_TECHNIQUE = "T1110 Brute Force"

NEEDED_COLUMNS = ["_time", "EventCode", "Target_Account", "Logon_Type",
                  "Sub_Status", "Source_Network_Address"]

EVENT_NAMES = {
    "4624": "Successful login",
    "4625": "Failed login",
    "4720": "Account created",
    "4724": "Password reset",
    "4740": "Account locked",
    "4767": "Account unlocked",
}


def read_events(file_path):
    """Open the CSV file and return its rows as a list."""
    with open(file_path, encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def choose_file():
    """Use the file named after the command, or the sample file."""
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    return SAMPLE_FILE


def check_events(events):
    """Stop with a clear message if the file cannot be used."""
    if not events:
        sys.exit("The file has no events in it.")
    for column in NEEDED_COLUMNS:
        if column not in events[0]:
            sys.exit(f"The file has no column called {column}.")


def count_events(events, event_code):
    """Count how many events have this event code."""
    total = 0
    for event in events:
        if event["EventCode"] == event_code:
            total = total + 1
    return total


def count_failures_by_account(events):
    """Count the failed logins for each account."""
    failures = {}
    for event in events:
        if event["EventCode"] == FAILED_LOGIN:
            account = event["Target_Account"]
            failures[account] = failures.get(account, 0) + 1
    return failures


def get_time(event):
    """Turn the event's time from text into a real date and time."""
    return datetime.fromisoformat(event["_time"])


def keep_recent(failure_times, now):
    """Keep only the failures inside the time window before now."""
    recent = []
    for failure_time in failure_times:
        if now - failure_time <= TIME_WINDOW:
            recent.append(failure_time)
    return recent


def find_break_ins(events):
    """Find accounts with many recent failed logins followed by a success."""
    failure_times = {}
    alerts = []
    for event in sorted(events, key=get_time):
        account = event["Target_Account"]
        time = get_time(event)
        if event["EventCode"] == FAILED_LOGIN:
            failure_times.setdefault(account, []).append(time)
        elif event["EventCode"] == SUCCESSFUL_LOGIN:
            recent = keep_recent(failure_times.get(account, []), time)
            if len(recent) >= MIN_FAILURES:
                alerts.append({
                    "account": account,
                    "failures": len(recent),
                    "first_failure": recent[0],
                    "success_time": event["_time"],
                })
            failure_times[account] = []
    return alerts


def find_password_guessing(events):
    """Find each round of many failed logins close together."""
    failure_times = {}
    current_round = {}
    guessing = []
    for event in sorted(events, key=get_time):
        if event["EventCode"] == FAILED_LOGIN:
            account = event["Target_Account"]
            time = get_time(event)
            recent = keep_recent(failure_times.get(account, []), time)
            if not recent:
                # No failures in the last 15 minutes, so a new round starts
                current_round[account] = None
            recent.append(time)
            failure_times[account] = recent
            if len(recent) >= MIN_FAILURES:
                if current_round[account] is None:
                    alert = {"account": account, "failures": 0,
                             "first_failure": recent[0]}
                    current_round[account] = alert
                    guessing.append(alert)
                alert = current_round[account]
                alert["failures"] = max(alert["failures"], len(recent))
    return guessing


def explain_break_in(alert):
    """Describe a possible break-in in plain English."""
    success_time = datetime.fromisoformat(alert["success_time"])
    return f"""[HIGH] Possible break-in: {alert["account"]}
  What happened: {alert["failures"]} failed logins, then a successful login at {success_time:%Y-%m-%d %H:%M:%S}.
  Why it matters: someone may have guessed the password and got in.
  What to do: ask the account owner if it was them. If not, reset the
              password and check what the account did after the login.
  MITRE ATT&CK: {MITRE_TECHNIQUE}
"""


def explain_guessing(alert):
    """Describe password guessing in plain English."""
    return f"""[MEDIUM] Password guessing: {alert["account"]}
  What happened: {alert["failures"]} failed logins within {WINDOW_MINUTES} minutes, starting at {alert["first_failure"]:%Y-%m-%d %H:%M:%S}.
  Why it matters: someone may be trying to guess the password.
  What to do: check where the logins came from, and whether any
              login worked afterwards.
  MITRE ATT&CK: {MITRE_TECHNIQUE}
"""


def get_incident_events(events, alert):
    """Get the account's events from the first failure to the success."""
    success_time = datetime.fromisoformat(alert["success_time"])
    incident = []
    for event in sorted(events, key=get_time):
        if event["Target_Account"] == alert["account"]:
            if alert["first_failure"] <= get_time(event) <= success_time:
                incident.append(event)
    return incident


def list_values(events, column):
    """List the different values in one column of the login events."""
    values = set()
    for event in events:
        if event["EventCode"] in (FAILED_LOGIN, SUCCESSFUL_LOGIN) and event[column]:
            values.add(event[column])
    return ", ".join(sorted(values)) or "not recorded"


def draft_report(events, alert):
    """Write a draft incident report. The TODO parts are for a person."""
    incident = get_incident_events(events, alert)
    start = alert["first_failure"]
    end = datetime.fromisoformat(alert["success_time"])

    timeline = ""
    for event in incident:
        name = EVENT_NAMES.get(event["EventCode"], "Other event")
        timeline += f"| {get_time(event):%H:%M:%S} | {event['EventCode']} | {name} |\n"

    return f"""# DRAFT Incident Report: Possible Break-in

> Drafted by a tool. A person must check it and finish every TODO.

| | |
|---|---|
| **When** | {start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S} |
| **Severity** | High (suggested) |
| **Verdict** | TODO: true positive or false positive? |
| **Affected** | Account `{alert["account"]}`. TODO: which computer? |
| **MITRE ATT&CK** | {MITRE_TECHNIQUE} |

## Summary

The account `{alert["account"]}` had {alert["failures"]} failed logins, followed by a successful login at {end:%H:%M:%S}. This can mean that someone guessed the password.

TODO: add what you found, in one or two sentences.

## Timeline

| Time | Event ID | What happened |
|---|---|---|
{timeline}
## Evidence

- **Source address:** {list_values(incident, "Source_Network_Address")}
- **Logon type:** {list_values(incident, "Logon_Type")}
- **Failure code:** {list_values(incident, "Sub_Status")}

TODO: explain what these values mean.

## Verdict

TODO: is it a true positive? Say why, and say what you don't know.

## Recommended actions

TODO: check that these fit this incident.

1. Ask the account's owner, by phone or in person, if it was them.
2. If not, disable the account and end its active sessions.
3. Reset the password.
4. Check what the account did after {end:%H:%M:%S}.
5. Check whether the same address tried other accounts.
"""


def save_report(alert, text):
    """Save the draft, but never replace a report that already exists."""
    success_time = datetime.fromisoformat(alert["success_time"])
    file_path = REPORT_FOLDER / f"{alert['account']}-{success_time:%Y-%m-%d-%H%M%S}.md"
    if file_path.exists():
        print("Report already exists, not changed:", file_path.name)
        return
    REPORT_FOLDER.mkdir(exist_ok=True)
    file_path.write_text(text, encoding="utf-8")
    print("Draft report saved:", file_path.name)


if __name__ == "__main__":
    data_file = choose_file()
    if not data_file.is_file():
        sys.exit(f"File not found: {data_file}")
    events = read_events(data_file)
    check_events(events)

    print("Reading file:     ", data_file.name)
    print("Events read:      ", len(events))
    print("Failed logins:    ", count_events(events, FAILED_LOGIN))
    print("Successful logins:", count_events(events, SUCCESSFUL_LOGIN))

    print()
    print("Failed logins by account:")
    for account, total in count_failures_by_account(events).items():
        print(" ", account, "-", total)

    print()
    print("ALERTS")
    print()
    alerts = find_break_ins(events)
    guessing = find_password_guessing(events)
    for alert in alerts:
        print(explain_break_in(alert))
    for alert in guessing:
        print(explain_guessing(alert))
    if not alerts and not guessing:
        print("No attacks found.")

    for alert in alerts:
        save_report(alert, draft_report(events, alert))
