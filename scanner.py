#!/usr/bin/env python3
"""
Web Vulnerability Scanner
Detects LFI, SQLi, XSS, missing security headers, and exposed sensitive files.
For authorized penetration testing only.
"""

import argparse
import sys

from colorama import Fore, Style, init

from checks import Finding
from checks import headers as check_headers
from checks import lfi as check_lfi
from checks import sensitive as check_sensitive
from checks import sqli as check_sqli
from checks import xss as check_xss
from config import MAX_CRAWL_DEPTH, MAX_URLS, REQUEST_DELAY, REQUEST_TIMEOUT
from core.crawler import crawl
from core.reporter import export_json, print_findings
from core.requester import Requester

init(autoreset=True)

BANNER = f"""{Fore.CYAN}
╔══════════════════════════════════════════════════╗
║   Web Vulnerability Scanner                      ║
║   LFI · SQLi · XSS · Headers · Sensitive Files   ║
║   github.com/XDibox/web-scanner                  ║
╚══════════════════════════════════════════════════╝
{Fore.YELLOW}  [!] Use only on targets you have permission to test.
{Style.RESET_ALL}"""


def _parse_args():
    p = argparse.ArgumentParser(
        description='Web Vulnerability Scanner — for authorized testing only'
    )
    p.add_argument('target',             help='Target URL (e.g. http://example.com)')
    p.add_argument('--timeout',          type=int,   default=REQUEST_TIMEOUT)
    p.add_argument('--delay',            type=float, default=REQUEST_DELAY)
    p.add_argument('--depth',            type=int,   default=MAX_CRAWL_DEPTH)
    p.add_argument('--max-urls',         type=int,   default=MAX_URLS)
    p.add_argument('--proxy',            default=None, help='HTTP proxy (e.g. http://127.0.0.1:8080)')
    p.add_argument('--output',           default=None, help='Export findings to JSON file')
    p.add_argument('--skip-crawl',       action='store_true', help='Only test the target URL, no crawling')
    p.add_argument('--checks',           default='all',
                   help='Comma-separated checks to run: lfi,sqli,xss,headers,sensitive (default: all)')
    return p.parse_args()


def _log(msg: str):
    print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}")


def main():
    args = _parse_args()
    print(BANNER)

    enabled = set(args.checks.split(',')) if args.checks != 'all' else {'lfi', 'sqli', 'xss', 'headers', 'sensitive'}

    requester = Requester(timeout=args.timeout, delay=args.delay, proxy=args.proxy)
    findings: list[Finding] = []

    # ── Header check (always on root URL) ─────────────────────────────────────
    if 'headers' in enabled:
        _log(f'Checking security headers on {args.target}')
        findings += check_headers.check(args.target, requester)

    # ── Sensitive file discovery ───────────────────────────────────────────────
    if 'sensitive' in enabled:
        _log('Probing for sensitive files and directories')
        findings += check_sensitive.check(args.target, requester)

    # ── Crawl ─────────────────────────────────────────────────────────────────
    if args.skip_crawl:
        crawl_result = None
        urls_with_params = {}
        forms = []
    else:
        _log(f'Crawling {args.target} (depth={args.depth}, max={args.max_urls} URLs)')
        crawl_result = crawl(args.target, requester,
                             max_depth=args.depth, max_urls=args.max_urls)
        urls_with_params = crawl_result.params
        forms = crawl_result.forms
        _log(f'Found {len(crawl_result.urls)} URLs, '
             f'{len(urls_with_params)} with parameters, '
             f'{len(forms)} forms')

    # ── Injection checks ───────────────────────────────────────────────────────
    for url, params in urls_with_params.items():
        if 'lfi' in enabled:
            _log(f'LFI  → {url} ({params})')
            findings += check_lfi.check_url_params(url, params, requester)

        if 'sqli' in enabled:
            _log(f'SQLi → {url} ({params})')
            findings += check_sqli.check_url_params(url, params, requester)

        if 'xss' in enabled:
            _log(f'XSS  → {url} ({params})')
            findings += check_xss.check_url_params(url, params, requester)

    for form in forms:
        if 'lfi' in enabled:
            findings += check_lfi.check_forms([form], requester)
        if 'sqli' in enabled:
            findings += check_sqli.check_forms([form], requester)
        if 'xss' in enabled:
            findings += check_xss.check_forms([form], requester)

    # ── Report ────────────────────────────────────────────────────────────────
    print_findings(findings, args.target)

    if args.output:
        export_json(findings, args.output, args.target)


if __name__ == '__main__':
    main()
