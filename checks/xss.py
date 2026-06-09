import urllib.parse

from checks import Finding
from config import XSS_MARKER, XSS_PAYLOADS
from core.crawler import Form
from core.requester import Requester


def _inject_param(url: str, param: str, payload: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    return parsed._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()


def check_url_params(url: str, params: list[str],
                     requester: Requester) -> list[Finding]:
    findings = []
    for param in params:
        for payload in XSS_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            resp = requester.get(test_url)
            if not resp:
                continue
            if XSS_MARKER in resp.body:
                findings.append(Finding(
                    check='XSS',
                    severity='HIGH',
                    url=url,
                    parameter=param,
                    payload=payload,
                    evidence=f'Payload reflected in response: {XSS_MARKER}',
                    description=f'Reflected XSS in parameter "{param}". '
                                'Payload was returned unescaped in the response body.',
                    remediation='HTML-encode all user-controlled output. '
                                'Apply a Content-Security-Policy header.',
                ))
                break
    return findings


def check_forms(forms: list[Form], requester: Requester) -> list[Finding]:
    findings = []
    for form in forms:
        for param in form.params:
            for payload in XSS_PAYLOADS:
                data = {p: 'test' for p in form.params}
                data[param] = payload

                resp = (requester.post(form.action, data)
                        if form.method == 'POST'
                        else requester.get(form.action, data))
                if not resp:
                    continue
                if XSS_MARKER in resp.body:
                    findings.append(Finding(
                        check='XSS',
                        severity='HIGH',
                        url=form.action,
                        parameter=param,
                        payload=payload,
                        evidence=f'Payload reflected in response: {XSS_MARKER}',
                        description=f'Reflected XSS in form field "{param}" '
                                    f'({form.method} {form.action}).',
                        remediation='HTML-encode all user-controlled output. '
                                    'Apply a Content-Security-Policy header.',
                    ))
                    break
    return findings
