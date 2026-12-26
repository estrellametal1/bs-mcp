"""A fresh isolated browser per read job; no personal profiles or old CDP ports.

SSRF guard: the target host must resolve to public addresses only, and every
redirect hop is re-checked through a request route, so a public page can never
bounce the read onto loopback, private, link-local or other reserved ranges.
"""
import ipaddress
import socket
from pathlib import Path
from urllib.parse import urlsplit


def _host_is_public(host: str) -> bool:
    """True only when every resolved address is public."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    if not infos:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_unspecified or ip.is_multicast or ip.is_reserved):
            return False
    return True


def _check_url(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Only credential-free HTTP(S) URLs are supported')
    if not _host_is_public(parsed.hostname):
        raise ValueError('private, loopback and link-local hosts are refused')


class IsolatedBrowserReader:
    def __call__(self, job, cancel):
        args = job['arguments']; url = str(args['url'])
        _check_url(url)
        if cancel.is_set():return {'cancelled':True}
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=str(Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')),headless=True)
            context=browser.new_context()

            def _guard(route):
                # Re-check every hop: redirects must not land on private targets.
                try:
                    u = urlsplit(route.request.url)
                    if (u.scheme not in ('http', 'https') or not u.hostname
                            or u.username or u.password
                            or not _host_is_public(u.hostname)):
                        route.abort()
                        return
                except Exception:
                    route.abort()
                    return
                route.continue_()

            context.route('**/*', _guard)
            try:
                page=context.new_page()
                response=page.goto(url,wait_until='domcontentloaded',timeout=15000)
                if cancel.is_set():return {'cancelled':True}
                return {'device_id':job['device_id'],'actor_id':job['actor_id'],'browser_kind':'isolated_chrome_read','url':page.url,'title':page.title(),'http_status':response.status if response else None,'text':page.locator('body').inner_text(timeout=3000)[:8000],'personal_profile_used':False,'desktop_input_performed':False}
            finally:browser.close()
