"""Reads Linux SSH logs and flags suspicious login activity."""
import re
import pandas as pd

LINE = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]{8})\s.*sshd\[\d+\]:\s"
    r"(?P<status>Failed|Accepted) \w+ for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)"
)
COLUMNS = ["time", "status", "user", "ip"]


def parse_log(text):
    """Turn raw log text into a table. Other kinds of lines are skipped."""
    rows = [m.groupdict() for m in map(LINE.search, text.splitlines()) if m]
    df = pd.DataFrame(rows, columns=COLUMNS)
    # SSH logs have no year, so a leap year is assumed to allow Feb 29.
    df["time"] = pd.to_datetime("2024 " + df["time"], format="%Y %b %d %H:%M:%S")
    return df.sort_values("time").reset_index(drop=True)


def max_in_window(times, minutes):
    """Largest number of events inside any time window of this length."""
    s = pd.Series(1, index=pd.DatetimeIndex(times))
    return int(s.rolling(f"{minutes}min", closed="both").sum().max())


def detect(df, threshold=5, minutes=5, user_limit=4):
    alerts = []

    def add(severity, rule, ip, detail, action):
        alerts.append(dict(severity=severity, rule=rule, ip=ip,
                           detail=detail, action=action))

    for ip, group in df.groupby("ip"):
        failed = group[group.status == "Failed"]
        if failed.empty:
            continue

        # Rule 1: many failures in a short time
        peak = max_in_window(failed.time, minutes)
        if peak >= threshold:
            add("Medium", "Possible brute force", ip,
                f"{peak} failures within {minutes} minutes",
                "Block or rate-limit the IP")

        # Rule 2: one IP trying many usernames
        users = failed.user.nunique()
        if users >= user_limit:
            add("Medium", "Possible username guessing", ip,
                f"{users} different usernames tried",
                "Block the IP and review the targeted accounts")

        # Rule 3: success soon after repeated failures for the same user
        for _, ok in group[group.status == "Accepted"].iterrows():
            start = ok.time - pd.Timedelta(minutes=minutes)
            before = failed[(failed.user == ok.user) &
                            failed.time.between(start, ok.time)]
            if len(before) >= threshold:
                add("High", "Login success after repeated failures", ip,
                    f"user '{ok.user}' logged in after {len(before)} failures",
                    "Verify with the user, reset the password, end the session")

    result = pd.DataFrame(alerts, columns=["severity", "rule", "ip", "detail", "action"])
    order = {"High": 0, "Medium": 1}
    return result.sort_values("severity", key=lambda s: s.map(order),
                              kind="stable").reset_index(drop=True)
