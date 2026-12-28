"""A fresh isolated browser per read job; no personal profiles or old CDP ports.

SSRF guard: the target host must resolve to globally routable public addresses
only, and every redirect hop is validated against the same rule *before* it is
followed (never delegating redirect following to Chromium's internal stack), so
a public page can never bounce a read onto loopback, private, link-local,
CGNAT or other non-global ranges.
"""
from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from urllib.parse import urljoin, urlsplit

REDIRECT_STATUSES = frozenset((301, 302, 303, 307, 308))
MAX_REDIRECTS = 10
_CROSS_ORIGIN_STRIP_HEADERS = frozenset(('authorization', 'cookie', 'proxy-authorization'))
_BODY_HEADERS = frozenset(('content-length', 'content-type'))


def _ip_is_public(raw_ip: str) -> bool:
    """True only when *raw_ip* is a globally routable public IP address."""
    try:
        # Strip optional IPv6 zone identifier (e.g. fe80::1%12) before parsing.
        ip = ipaddress.ip_address(str(raw_ip).split('%', 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (not ip.is_global or ip.is_private or ip.is_loopback
            or ip.is_link_local or ip.is_unspecified
            or ip.is_multicast or ip.is_reserved):
        return False
    return True


def _host_is_public(host: str) -> bool:
    """True only when every resolved address for *host* is public."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        return False
    if not infos:
        return False
    for info in infos:
        if not _ip_is_public(info[4][0]):
            return False
    return True


def _check_url(url: str) -> str:
    parsed = urlsplit(url)
    if (parsed.scheme not in ('http', 'https') or not parsed.hostname
            or parsed.username or parsed.password):
        raise ValueError('Only credential-free HTTP(S) URLs are supported')
    if not _host_is_public(parsed.hostname):
        raise ValueError('private, loopback and link-local hosts are refused')
    return url


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or '').lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == 'https' else 80)
    return (scheme, host, port)


def _clean_headers(headers: dict[str, str] | None, *, cross_origin: bool,
                   drop_body: bool) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lower = key.lower()
        if lower == 'host':
            continue
        if cross_origin and lower in _CROSS_ORIGIN_STRIP_HEADERS:
            continue
        if drop_body and lower in _BODY_HEADERS:
            continue
        cleaned[key] = value
    return cleaned


def _location_header(headers: dict[str, str] | None) -> str | None:
    for key, value in (headers or {}).items():
        if key.lower() == 'location' and value:
            return value
    return None


def _dispose_quietly(response) -> None:
    dispose = getattr(response, 'dispose', None)
    if callable(dispose):
        try:
            dispose()
        except Exception:
            pass


def _fetch_checked(url: str, fetch_fn, *, method: str = 'GET',
                   headers: dict[str, str] | None = None, post_data=None,
                   max_redirects: int = MAX_REDIRECTS):
    """Fetch *url* with redirects disabled, validating every redirect hop first.

    ``fetch_fn`` is called as ``fetch_fn(url=..., method=..., headers=...,
    post_data=..., max_redirects=0)`` and must return an object exposing
    ``.status`` and ``.headers`` (such as Playwright's ``APIResponse``).
    Returns ``(final_url, final_response)``. Raises ``ValueError`` before
    contacting any disallowed redirect destination.
    """
    current_url = _check_url(url)
    current_method = method or 'GET'
    current_headers = _clean_headers(headers, cross_origin=False, drop_body=False)
    current_post_data = post_data

    for hop in range(max_redirects + 1):
        kwargs = {
            'url': current_url,
            'method': current_method,
            'headers': current_headers,
            'max_redirects': 0,
        }
        if current_post_data is not None:
            kwargs['post_data'] = current_post_data
        response = fetch_fn(**kwargs)
        status = getattr(response, 'status', None)
        location = _location_header(getattr(response, 'headers', None))
        if status not in REDIRECT_STATUSES or not location:
            return current_url, response
        _dispose_quietly(response)
        if hop >= max_redirects:
            raise ValueError('too many redirects')
        next_url = urljoin(current_url, location)
        # Enforce the destination rule BEFORE issuing the next hop.
        _check_url(next_url)
        drop_body = False
        if status == 303 or (status in (301, 302) and current_method.upper() == 'POST'):
            current_method = 'GET'
            current_post_data = None
            drop_body = True
        cross_origin = _origin(next_url) != _origin(current_url)
        current_headers = _clean_headers(
            current_headers, cross_origin=cross_origin, drop_body=drop_body)
        current_url = next_url

    raise ValueError('too many redirects')


class IsolatedBrowserReader:
    def __call__(self, job, cancel):
        args = job['arguments']
        url = str(args['url'])
        _check_url(url)
        if cancel.is_set():
            return {'cancelled': True}
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=str(Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')),
                headless=True,
            )
            context = browser.new_context()
            blocked_error: list[ValueError | None] = [None]
            final_url: list[str] = [url]

            def _guard(route):
                req = route.request
                is_main_nav = bool(req.is_navigation_request() and req.frame.parent_frame is None)
                try:
                    resolved_url, resp = _fetch_checked(
                        req.url,
                        route.fetch,
                        method=req.method,
                        headers=req.headers,
                        post_data=req.post_data_buffer,
                    )
                except ValueError as exc:
                    if is_main_nav and blocked_error[0] is None:
                        blocked_error[0] = exc
                    route.abort('blockedbyclient')
                    return
                except Exception:
                    route.abort('failed')
                    return
                if is_main_nav:
                    final_url[0] = resolved_url
                try:
                    route.fulfill(response=resp)
                finally:
                    _dispose_quietly(resp)

            context.route('**/*', _guard)
            try:
                page = context.new_page()
                try:
                    response = page.goto(url, wait_until='domcontentloaded', timeout=15000)
                except Exception:
                    if blocked_error[0] is not None:
                        raise blocked_error[0] from None
                    raise
                if blocked_error[0] is not None:
                    raise blocked_error[0]
                _check_url(final_url[0])
                if cancel.is_set():
                    return {'cancelled': True}
                return {
                    'device_id': job['device_id'],
                    'actor_id': job['actor_id'],
                    'browser_kind': 'isolated_chrome_read',
                    'url': final_url[0],
                    'title': page.title(),
                    'http_status': response.status if response else None,
                    'text': page.locator('body').inner_text(timeout=3000)[:8000],
                    'personal_profile_used': False,
                    'desktop_input_performed': False,
                }
            finally:
                browser.close()
