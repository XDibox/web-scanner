import urllib.parse

from checks import Finding
from config import SQLI_ERRORS, SQLI_PAYLOADS
from core.crawler import Form
from core.requester import Requester


def _inject_param(url: str, param: str, payload: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    return parsed._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()


def _has_error(body: str) -> str:
    body_lower = body.lower()
    for err in SQLI_ERRORS:
        if err in body_lower:
            return err
    return ''


def check_url_params(url: str, params: list[str],
                     requester: Requester) -> list[Finding]:
    findings = []
    for param in params:
        for payload in SQLI_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            resp = requester.get(test_url)
            if not resp:
                continue
            err = _has_error(resp.body)
            if err:
                findings.append(Finding(
                    check='SQLi',
                    severity='CRITICAL',
                    url=url,
                    parameter=param,
                    payload=payload,
                    evidence=err,
                    description=f'SQL Injection in parameter "{param}". '
                                f'Database error leaked: "{err}".',
                    remediation='Use parameterized queries / prepared statements. '
                                'Never concatenate user input into SQL strings.',
                ))
                break
    return findings


def check_forms(forms: list[Form], requester: Requester) -> list[Finding]:
    findings = []
    for form in forms:
        for param in form.params:
            for payload in SQLI_PAYLOADS:
                data = {p: 'test' for p in form.params}
                data[param] = payload

                resp = (requester.post(form.action, data)
                        if form.method == 'POST'
                        else requester.get(form.action, data))
                if not resp:
                    continue
                err = _has_error(resp.body)
                if err:
                    findings.append(Finding(
                        check='SQLi',
                        severity='CRITICAL',
                        url=form.action,
                        parameter=param,
                        payload=payload,
                        evidence=err,
                        description=f'SQL Injection in form field "{param}" '
                                    f'({form.method} {form.action}).',
                        remediation='Use parameterized queries / prepared statements.',
                    ))
                    break
    return findings
