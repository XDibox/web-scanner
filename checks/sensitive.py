import urllib.parse

from checks import Finding
from config import SENSITIVE_FILES
from core.requester import Requester


def check(base_url: str, requester: Requester) -> list[Finding]:
    findings = []
    base = base_url.rstrip('/') + '/'

    for path, severity, description in SENSITIVE_FILES:
        url = urllib.parse.urljoin(base, path)
        resp = requester.get(url)
        if not resp:
            continue

        if resp.status in (200, 403):
            # 403 still confirms the resource exists
            status_note = '' if resp.status == 200 else ' (403 — exists but access denied)'
            findings.append(Finding(
                check='Sensitive File',
                severity=severity if resp.status == 200 else 'LOW',
                url=url,
                evidence=f'HTTP {resp.status}{status_note}',
                description=description,
                remediation=f'Remove or restrict access to "{path}" on the web server.',
            ))

    return findings
