from checks import Finding
from config import SECURITY_HEADERS
from core.requester import Requester


def check(url: str, requester: Requester) -> list[Finding]:
    resp = requester.get(url)
    if not resp:
        return []

    findings = []
    resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in resp_headers_lower:
            findings.append(Finding(
                check='Missing Header',
                severity=meta['severity'],
                url=url,
                parameter=header,
                evidence=f'Header "{header}" not present in response',
                description=meta['description'],
                remediation=meta['remediation'],
            ))

    # Bonus: flag Server header leaking version info
    server = resp.headers.get('Server', '')
    if server and any(c.isdigit() for c in server):
        findings.append(Finding(
            check='Info Disclosure',
            severity='LOW',
            url=url,
            parameter='Server',
            evidence=f'Server: {server}',
            description='Server header reveals software version, aiding fingerprinting.',
            remediation='Configure the server to suppress or genericize the Server header.',
        ))

    # Bonus: flag X-Powered-By
    powered = resp.headers.get('X-Powered-By', '')
    if powered:
        findings.append(Finding(
            check='Info Disclosure',
            severity='LOW',
            url=url,
            parameter='X-Powered-By',
            evidence=f'X-Powered-By: {powered}',
            description='X-Powered-By header reveals backend technology.',
            remediation='Remove the X-Powered-By header from server/framework config.',
        ))

    return findings
