# Failed Login Detector

A small web app that reads Linux SSH logs and flags suspicious logins.

## Run
    pip install -r requirements.txt
    streamlit run app.py

Run these inside the project folder, then tick "Use the sample log".
The sample log is made-up data for testing.

## Detection rules (defaults, adjustable in the sidebar)
| Rule | Condition | Severity |
|---|---|---|
| Brute force | 5+ failures from one IP within 5 minutes | Medium |
| Username guessing | 4+ usernames failed from one IP (whole file) | Medium |
| Success after failures | Login succeeds after 5+ failures (same IP and user, within 5 minutes) | High |

## Limitations
- Reads only "Failed ..." and "Accepted ..." sshd lines in the classic syslog time format.
- Logs have no year, so logs spanning New Year will be ordered wrongly.
- Alerts need human review: a user who forgot a password can trigger them.
