import urllib.parse

from checks import Finding
from config import LFI_PAYLOADS, LFI_SIGNATURES
from core.crawler import Form
from core.requester import Requester


def _inject_param(url: str, param: str, payload: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return parsed._replace(query=new_query).geturl()


def _has_signature(body: str) -> str:
    body_lower = body.lower()
    for sig in LFI_SIGNATURES:
        if sig.lower() in body_lower:
            return sig
    return ''


def check_url_params(url: str, params: list[str],
                     requester: Requester) -> list[Finding]:
    findings = []
    for param in params:
        for payload in LFI_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            resp = requester.get(test_url)
            if not resp:
                continue
            sig = _has_signature(resp.body)
            if sig:
                findings.append(Finding(
                    check='LFI',
                    severity='HIGH',
                    url=url,
                    parameter=param,
                    payload=payload,
                    evidence=sig,
                    description=f'Local File Inclusion in parameter "{param}". '
                                f'Server returned content matching "{sig}".',
                    remediation='Validate and whitelist allowed file paths. '
                                'Never pass user input directly to file-read functions.',
                ))
                break  # one confirmed finding per param is enough
    return findings


def check_forms(forms: list[Form], requester: Requester) -> list[Finding]:
    findings = []
    for form in forms:
        for param in form.params:
            for payload in LFI_PAYLOADS:
                data = {p: 'test' for p in form.params}
                data[param] = payload

                if form.method == 'POST':
                    resp = requester.post(form.action, data)
                else:
                    resp = requester.get(form.action, data)

                if not resp:
                    continue
                sig = _has_signature(resp.body)
                if sig:
                    findings.append(Finding(
                        check='LFI',
                        severity='HIGH',
                        url=form.action,
                        parameter=param,
                        payload=payload,
                        evidence=sig,
                        description=f'Local File Inclusion in form field "{param}" '
                                    f'({form.method} {form.action}).',
                        remediation='Validate and whitelist allowed file paths.',
                    ))
                    break
    return findings
