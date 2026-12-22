"""A fresh isolated browser per read job; no personal profiles or old CDP ports."""
from pathlib import Path
from urllib.parse import urlsplit

class IsolatedBrowserReader:
    def __call__(self,job,cancel):
        args=job['arguments'];url=str(args['url']);parsed=urlsplit(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('Only credential-free HTTP(S) URLs are supported')
        if cancel.is_set():return {'cancelled':True}
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=str(Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')),headless=True)
            try:
                page=browser.new_page()
                response=page.goto(url,wait_until='domcontentloaded',timeout=15000)
                if cancel.is_set():return {'cancelled':True}
                return {'device_id':job['device_id'],'actor_id':job['actor_id'],'browser_kind':'isolated_chrome_read','url':page.url,'title':page.title(),'http_status':response.status if response else None,'text':page.locator('body').inner_text(timeout=3000)[:8000],'personal_profile_used':False,'desktop_input_performed':False}
            finally:browser.close()
