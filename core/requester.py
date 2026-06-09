import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from config import REQUEST_DELAY, REQUEST_TIMEOUT, USER_AGENT


@dataclass
class Response:
    url:     str
    status:  int
    headers: dict
    body:    str


class Requester:
    def __init__(self, timeout: int = REQUEST_TIMEOUT,
                 delay: float = REQUEST_DELAY,
                 proxy: str | None = None):
        self._timeout = timeout
        self._delay   = delay
        self._headers = {'User-Agent': USER_AGENT}

        if proxy:
            self._opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({'http': proxy, 'https': proxy})
            )
        else:
            self._opener = urllib.request.build_opener()

    def get(self, url: str, params: dict | None = None) -> Response | None:
        if params:
            url = url + '?' + urllib.parse.urlencode(params)
        return self._request('GET', url)

    def post(self, url: str, data: dict) -> Response | None:
        encoded = urllib.parse.urlencode(data).encode()
        return self._request('POST', url, data=encoded)

    def _request(self, method: str, url: str,
                 data: bytes | None = None) -> Response | None:
        time.sleep(self._delay)
        try:
            req = urllib.request.Request(url, data=data, headers=self._headers,
                                         method=method)
            with self._opener.open(req, timeout=self._timeout) as resp:
                body = resp.read().decode('utf-8', errors='replace')
                headers = dict(resp.headers)
                return Response(url=resp.url, status=resp.status,
                                headers=headers, body=body)
        except urllib.error.HTTPError as e:
            body = e.read().decode('utf-8', errors='replace')
            return Response(url=url, status=e.code,
                            headers=dict(e.headers), body=body)
        except Exception:
            return None
