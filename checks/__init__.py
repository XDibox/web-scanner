from dataclasses import dataclass


@dataclass
class Finding:
    check:       str
    severity:    str        # CRITICAL / HIGH / MEDIUM / LOW / INFO
    url:         str
    parameter:   str = ''
    payload:     str = ''
    evidence:    str = ''
    description: str = ''
    remediation: str = ''
