import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .requester import Requester


@dataclass
class Form:
    action:  str
    method:  str        # GET or POST
    params:  list[str]  # parameter names


@dataclass
class CrawlResult:
    urls:  list[str]        = field(default_factory=list)
    forms: list[Form]       = field(default_factory=list)
    # url → list of query param names
    params: dict[str, list[str]] = field(default_factory=dict)


class _LinkParser(HTMLParser):
    def __init__(self, base: str):
        super().__init__()
        self.base   = base
        self.links:  list[str] = []
        self.forms:  list[dict] = []
        self._form:  dict | None = None

    def handle_starttag(self, tag: str, attrs: list):
        d = dict(attrs)
        if tag == 'a' and 'href' in d:
            self.links.append(self._abs(d['href']))
        elif tag == 'form':
            self._form = {
                'action': self._abs(d.get('action', self.base)),
                'method': d.get('method', 'get').upper(),
                'inputs': [],
            }
        elif tag == 'input' and self._form is not None:
            name = d.get('name')
            if name:
                self._form['inputs'].append(name)

    def handle_endtag(self, tag: str):
        if tag == 'form' and self._form:
            self.forms.append(self._form)
            self._form = None

    def _abs(self, href: str) -> str:
        return urllib.parse.urljoin(self.base, href)


def _same_origin(url: str, base: str) -> bool:
    p1 = urllib.parse.urlparse(url)
    p2 = urllib.parse.urlparse(base)
    return p1.netloc == p2.netloc


def _params_from_url(url: str) -> list[str]:
    parsed = urllib.parse.urlparse(url)
    return list(urllib.parse.parse_qs(parsed.query).keys())


def crawl(target: str, requester: Requester,
          max_depth: int = 2, max_urls: int = 50) -> CrawlResult:
    result  = CrawlResult()
    visited = set()
    queue   = [(target, 0)]

    while queue:
        url, depth = queue.pop(0)
        clean = url.split('#')[0]

        if clean in visited or len(visited) >= max_urls:
            continue
        visited.add(clean)

        resp = requester.get(url)
        if not resp or resp.status >= 400:
            continue

        result.urls.append(clean)

        params = _params_from_url(clean)
        if params:
            result.params[clean] = params

        parser = _LinkParser(clean)
        try:
            parser.feed(resp.body)
        except Exception:
            pass

        for form_data in parser.forms:
            if form_data['inputs']:
                form = Form(
                    action=form_data['action'],
                    method=form_data['method'],
                    params=form_data['inputs'],
                )
                result.forms.append(form)

        if depth < max_depth:
            for link in parser.links:
                link_clean = link.split('#')[0]
                if _same_origin(link, target) and link_clean not in visited:
                    queue.append((link, depth + 1))

    return result
