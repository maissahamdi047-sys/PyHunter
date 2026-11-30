"""Correspondance MITRE ATT&CK (techniques utilisées par les règles PyHunter)."""

TECHNIQUES = {
    "T1046":     ("Network Service Discovery", "Discovery"),
    "T1110":     ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078":     ("Valid Accounts", "Defense Evasion / Persistence / Initial Access"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "Command and Control"),
    "T1048":     ("Exfiltration Over Alternative Protocol", "Exfiltration"),
}


def describe(tid: str) -> dict:
    name, tactic = TECHNIQUES.get(tid, ("(technique non référencée)", "?"))
    return {"id": tid, "nom": name, "tactique": tactic,
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}
