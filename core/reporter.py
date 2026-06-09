import json
from dataclasses import asdict
from datetime import datetime

from colorama import Fore, Style

from checks import Finding

_SEV_COLOR = {
    'CRITICAL': Fore.MAGENTA,
    'HIGH':     Fore.RED,
    'MEDIUM':   Fore.YELLOW,
    'LOW':      Fore.CYAN,
    'INFO':     Fore.WHITE,
}

_SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']


def _section(title: str):
    print(f"\n{Fore.CYAN}{'─' * 64}\n  {title}\n{'─' * 64}{Style.RESET_ALL}")


def print_findings(findings: list[Finding], target: str):
    if not findings:
        print(f"\n{Fore.GREEN}[+] No vulnerabilities found.{Style.RESET_ALL}\n")
        return

    counts = {s: sum(1 for f in findings if f.severity == s) for s in _SEV_ORDER}

    print(f"\n{Fore.CYAN}{'═' * 64}")
    print(f"  SCAN REPORT  |  {target}")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    print(f"{'═' * 64}{Style.RESET_ALL}")

    _section('SEVERITY SUMMARY')
    total = len(findings)
    for sev in _SEV_ORDER:
        count = counts[sev]
        if count == 0:
            continue
        color = _SEV_COLOR[sev]
        bar_len = int(28 * count / total)
        bar = '█' * bar_len + '░' * (28 - bar_len)
        print(f"  {color}{sev:<10}{Style.RESET_ALL}  {bar}  {count:>3}")
    print(f"\n  Total findings: {total}")

    _section('FINDINGS')
    for sev in _SEV_ORDER:
        for f in findings:
            if f.severity != sev:
                continue
            color = _SEV_COLOR[sev]
            print(f"\n  {color}[{f.severity}] {f.check}{Style.RESET_ALL}")
            print(f"  URL       : {f.url}")
            if f.parameter:
                print(f"  Parameter : {f.parameter}")
            if f.payload:
                print(f"  Payload   : {f.payload}")
            if f.evidence:
                print(f"  Evidence  : {f.evidence}")
            print(f"  Details   : {f.description}")
            print(f"  Fix       : {f.remediation}")

    print(f"\n{Fore.CYAN}{'═' * 64}{Style.RESET_ALL}\n")


def export_json(findings: list[Finding], path: str, target: str):
    report = {
        'target':    target,
        'timestamp': datetime.now().isoformat(),
        'total':     len(findings),
        'findings':  [asdict(f) for f in findings],
    }
    with open(path, 'w', encoding='utf-8') as fp:
        json.dump(report, fp, indent=2)
    print(f"{Fore.GREEN}[+] Report saved to: {path}{Style.RESET_ALL}")
