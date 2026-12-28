"""Unit tests for browser_adapter SSRF and hop-by-hop redirect enforcement.

Runs on the Python standard library only (no Chrome or Playwright required).
"""
from __future__ import annotations

from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import browser_adapter


class FakeResponse:
    def __init__(self, status: int, headers: dict[str, str] | None = None, body: bytes = b'ok'):
        self.status = status
        self.headers = dict(headers or {})
        self.body_bytes = body
        self.disposed = False

    def dispose(self) -> None:
        self.disposed = True


def _fake_getaddrinfo(mapping: dict[str, list[str]]):
    def _resolver(host, port, *args, **kwargs):
        ips = mapping.get(host)
        if not ips:
            raise socket.gaierror(f'unknown host: {host}')
        out = []
        for ip in ips:
            fam = socket.AF_INET6 if ':' in ip else socket.AF_INET
            sockaddr = (ip, 0, 0, 0) if fam == socket.AF_INET6 else (ip, 0)
            out.append((fam, socket.SOCK_STREAM, 0, '', sockaddr))
        return out
    return _resolver


class BrowserAdapterDestinationRuleTests(unittest.TestCase):
    def test_ip_classification_refuses_non_global_ranges(self):
        for bad in (
            '127.0.0.1',
            '10.0.0.5',
            '172.16.0.1',
            '192.168.1.1',
            '169.254.169.254',
            '100.64.0.1',        # CGNAT / shared address space
            '0.0.0.0',
            '224.0.0.1',         # multicast
            '::1',
            'fe80::1',
            'fe80::1%12',
            'fc00::1',
            '::ffff:127.0.0.1',
            '::ffff:169.254.169.254',
            '::ffff:10.0.0.1',
            'not-an-ip',
        ):
            self.assertFalse(browser_adapter._ip_is_public(bad), f'expected {bad} to be refused')
        for good in ('93.184.216.34', '1.1.1.1', '2606:2800:220:1:248:1893:25c8:1946'):
            self.assertTrue(browser_adapter._ip_is_public(good), f'expected {good} to be allowed')

    def test_check_url_refuses_bad_schemes_userinfo_and_mixed_dns(self):
        resolver = _fake_getaddrinfo({
            'public.example': ['93.184.216.34'],
            'mixed.example': ['93.184.216.34', '127.0.0.1'],
            'private.example': ['192.168.1.10'],
        })
        with patch.object(browser_adapter.socket, 'getaddrinfo', side_effect=resolver):
            self.assertEqual('https://public.example/page', browser_adapter._check_url('https://public.example/page'))
            for bad in (
                'file:///C:/Windows/win.ini',
                'javascript:alert(1)',
                'ftp://public.example/file',
                'https://user:pass@public.example/',
                'https://user@public.example/',
                'http://mixed.example/',
                'http://private.example/',
                'http://unresolvable.invalid/',
            ):
                with self.assertRaises(ValueError, msg=f'expected {bad} to be refused'):
                    browser_adapter._check_url(bad)


class BrowserAdapterRedirectGuardTests(unittest.TestCase):
    DNS = {
        'pub1.example': ['93.184.216.34'],
        'pub2.example': ['1.1.1.1'],
        'loopback.example': ['127.0.0.1'],
        'metadata.example': ['169.254.169.254'],
        'lan.example': ['192.168.1.25'],
        'mapped6.example': ['::ffff:127.0.0.1'],
        'cgnat.example': ['100.64.1.2'],
    }

    def test_public_redirect_chain_follows_each_hop_with_max_redirects_zero(self):
        calls = []

        def fake_fetch(*, url, method, headers, max_redirects, post_data=None):
            calls.append({'url': url, 'method': method, 'headers': dict(headers), 'max_redirects': max_redirects, 'post_data': post_data})
            if url == 'https://pub1.example/start':
                return FakeResponse(302, {'Location': '/relative-hop'})
            if url == 'https://pub1.example/relative-hop':
                return FakeResponse(301, {'location': 'https://pub2.example/final'})
            return FakeResponse(200, {'content-type': 'text/html'}, b'<h1>ok</h1>')

        with patch.object(browser_adapter.socket, 'getaddrinfo', side_effect=_fake_getaddrinfo(self.DNS)):
            final_url, resp = browser_adapter._fetch_checked(
                'https://pub1.example/start',
                fake_fetch,
                method='POST',
                headers={'Host': 'pub1.example', 'Authorization': 'Bearer secret', 'Cookie': 'sid=1', 'Accept': 'text/html'},
                post_data=b'x=1',
            )

        self.assertEqual('https://pub2.example/final', final_url)
        self.assertEqual(200, resp.status)
        self.assertEqual(3, len(calls))
        # Every single hop must disable automatic redirect following.
        self.assertTrue(all(c['max_redirects'] == 0 for c in calls))
        # Host header is never forwarded verbatim across hops.
        self.assertTrue(all('Host' not in c['headers'] for c in calls))
        # 302 on POST downgrades to GET and drops body; same-origin preserves headers.
        self.assertEqual('GET', calls[1]['method'])
        self.assertIsNone(calls[1]['post_data'])
        self.assertIn('Authorization', calls[1]['headers'])
        # Cross-origin hop strips Authorization and Cookie.
        self.assertNotIn('Authorization', calls[2]['headers'])
        self.assertNotIn('Cookie', calls[2]['headers'])
        self.assertEqual('text/html', calls[2]['headers']['Accept'])

    def test_redirect_to_disallowed_target_refused_before_following(self):
        disallowed_targets = [
            (301, 'http://127.0.0.1:18791/health'),
            (302, 'http://loopback.example/secret'),
            (303, 'http://169.254.169.254/latest/meta-data/'),
            (307, 'http://metadata.example/latest/meta-data/'),
            (308, 'http://lan.example/admin'),
            (302, 'http://mapped6.example/internal'),
            (302, 'http://cgnat.example/internal'),
            (302, 'http://[::1]:8080/'),
            (302, '//127.0.0.1:18791/health'),
            (302, 'file:///C:/Windows/win.ini'),
            (302, 'https://user:pass@pub2.example/leak'),
        ]
        with patch.object(browser_adapter.socket, 'getaddrinfo', side_effect=_fake_getaddrinfo(self.DNS)):
            for status, target in disallowed_targets:
                fetched_urls = []
                hop0_resp = FakeResponse(status, {'Location': target})

                def fake_fetch(*, url, method, headers, max_redirects, post_data=None):
                    fetched_urls.append(url)
                    self.assertEqual(0, max_redirects)
                    return hop0_resp

                with self.subTest(status=status, target=target):
                    with self.assertRaises(ValueError):
                        browser_adapter._fetch_checked('https://pub1.example/bounce', fake_fetch)
                    # Crucial: the disallowed redirect destination must NEVER be contacted.
                    self.assertEqual(['https://pub1.example/bounce'], fetched_urls)
                    self.assertTrue(hop0_resp.disposed)

    def test_second_hop_redirect_to_private_target_refused_before_following(self):
        fetched_urls = []

        def fake_fetch(*, url, method, headers, max_redirects, post_data=None):
            fetched_urls.append(url)
            if url == 'https://pub1.example/hop1':
                return FakeResponse(302, {'Location': 'https://pub2.example/hop2'})
            if url == 'https://pub2.example/hop2':
                return FakeResponse(307, {'Location': 'http://127.0.0.1:18791/mcp'})
            self.fail(f'disallowed target must never be fetched: {url}')

        with patch.object(browser_adapter.socket, 'getaddrinfo', side_effect=_fake_getaddrinfo(self.DNS)):
            with self.assertRaisesRegex(ValueError, 'private, loopback and link-local'):
                browser_adapter._fetch_checked('https://pub1.example/hop1', fake_fetch)
        self.assertEqual(['https://pub1.example/hop1', 'https://pub2.example/hop2'], fetched_urls)

    def test_redirect_loop_capped(self):
        fetched = []

        def fake_fetch(*, url, method, headers, max_redirects, post_data=None):
            fetched.append(url)
            return FakeResponse(302, {'Location': 'https://pub1.example/loop'})

        with patch.object(browser_adapter.socket, 'getaddrinfo', side_effect=_fake_getaddrinfo(self.DNS)):
            with self.assertRaisesRegex(ValueError, 'too many redirects'):
                browser_adapter._fetch_checked('https://pub1.example/loop', fake_fetch, max_redirects=3)
        self.assertEqual(4, len(fetched))


if __name__ == '__main__':
    unittest.main()
