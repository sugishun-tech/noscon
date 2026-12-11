#!/usr/bin/env python3
"""Run after build, e.g. FIREFOX=/usr/bin/firefox-esr python3 test/firefox.py.
Optionally set NOSCON_BENCH=1 to time warm, already-approved calls.

Marionette, a disposable profile and a loopback-only site. No Selenium,
geckodriver, persistent installation, real key or live relay required.
"""
import contextlib
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
EXT_ID = 'noscon@local.invalid'
LOCAL = '127.0.0.1'


class Site(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b'<!DOCTYPE html><script>window.early = typeof window.nostr</script>')
        if self.path == '/':
            self.wfile.write(b'<iframe src="/frame"></iframe>')


def wait(fn, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(0.05)
    raise TimeoutError(f'Firefox condition timed out (line {fn.__code__.co_firstlineno})')


class Marionette:
    def __init__(self, conn):
        self.conn = conn
        self.reader = conn.makefile('rb')
        self.index = 0
        assert self.read()['marionetteProtocol'] == 3

    def read(self):
        length = bytearray()
        while (b := self.reader.read(1)) != b':':
            if not b:
                raise EOFError('Marionette connection closed')
            length.extend(b)
        return json.loads(self.reader.read(int(length)))

    def call(self, name, **params):
        self.index += 1
        req = json.dumps([0, self.index, name, params]).encode()
        self.conn.sendall(str(len(req)).encode() + b':' + req)
        kind, index, error, result = self.read()
        assert (kind, index) == (1, self.index)
        if error:
            raise RuntimeError(name, error['message'])
        return result['value'] if isinstance(result, dict) and set(result) == {'value'} else result

    def js(self, script, *args):
        return self.call('WebDriver:ExecuteScript', script=script, args=list(args))

    def switch(self, handle):
        self.call('WebDriver:SwitchToWindow', handle=handle)

    def manage(self, action, **params):
        result = self.js('return browser.runtime.sendMessage(arguments[0])', dict(action=action, **params))
        assert result['ok'], result
        return result.get('value')

    def state(self):
        return self.manage('state')

    def visible(self, name):
        wait(lambda: self.js("return !!document.getElementById(arguments[0])?.getClientRects().length", name))

    def fill(self, name, value):
        self.visible(name)
        self.js("""
          const el = document.getElementById(arguments[0])
          el.value = arguments[1]
          el.dispatchEvent(new Event('input', {bubbles:true}))
          el.dispatchEvent(new Event('change', {bubbles:true}))
        """, name, value)

    def click(self, name):
        wait(lambda: self.js("""
            const el = document.getElementById(arguments[0])
            if (!el || !el.getClientRects().length || el.disabled) return false
            el.click()
            return true
        """, name))

    def handles(self):
        return set(self.call('WebDriver:GetWindowHandles'))


@contextlib.contextmanager
def run_firefox():
    with tempfile.TemporaryDirectory(prefix='noscon-test-') as tmp:
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            port = sock.getsockname()[1]
        uid = str(uuid.uuid4())
        prefs = {
            'marionette.port': port,
            'extensions.webextensions.uuids': json.dumps({EXT_ID: uid}),
            'browser.shell.checkDefaultBrowser': False,
            'browser.startup.page': 0,
            'browser.aboutwelcome.enabled': False,
            'datareporting.healthreport.uploadEnabled': False,
            'datareporting.policy.dataSubmissionEnabled': False,
            'toolkit.telemetry.enabled': False,
            'network.proxy.type': 1,
            'network.proxy.http': LOCAL,
            'network.proxy.http_port': 1,
            'network.proxy.ssl': LOCAL,
            'network.proxy.ssl_port': 1,
            'network.proxy.no_proxies_on': LOCAL,
        }
        Path(tmp, 'user.js').write_text(''.join(
            f'user_pref("{name}", {json.dumps(value)});\n' for name, value in prefs.items()))
        # ESR 153 requires this flag to load moz-extension:// in Marionette.
        # Used only for the throwaway profile and our own loopback site.
        cmd = [os.getenv('FIREFOX', 'firefox-esr'), '-headless', '-no-remote',
               '--remote-allow-system-access', '-profile', tmp, '-marionette', 'about:blank']
        env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp)
        with subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL) as proc:
            def connect():
                if proc.poll() is not None:
                    raise RuntimeError('Firefox failed to start')
                try:
                    return socket.create_connection((LOCAL, port), timeout=20)
                except ConnectionRefusedError:
                    return None

            try:
                with wait(connect, 30) as conn:
                    driver = Marionette(conn)
                    session = driver.call('WebDriver:NewSession')
                    print('Firefox', session['capabilities']['browserVersion'])
                    driver.call('WebDriver:SetTimeouts', script=8000)
                    try:
                        yield driver, f'moz-extension://{uid}/ui.html'
                    finally:
                        with contextlib.suppress(EOFError, OSError, RuntimeError, subprocess.TimeoutExpired):
                            driver.call('Marionette:Quit')
                            proc.wait(timeout=8)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()


def exercise(d, ui, url, path):
    assert d.call('Addon:Install', path=str(path), temporary=True) == EXT_ID
    d.call('WebDriver:Navigate', url=url)
    assert d.js('return window.early') == 'object'
    assert d.js('return window.frames[0].early') == 'undefined'
    assert d.js('return window.nostr.getRelays()') == {}
    assert d.js('return window.nostr.signEvent({}).then(() => false, () => true)')
    web = d.call('WebDriver:GetWindowHandle')
    settings = d.call('WebDriver:NewWindow', type='tab')['handle']
    d.switch(settings)
    d.call('WebDriver:Navigate', url=ui)
    assert d.js('return browser.runtime.id') == EXT_ID
    assert not d.state()['ready']
    password = str(uuid.uuid4())
    d.fill('initPass', password)
    d.fill('initAgain', password)
    d.click('initButton')
    wait(lambda: d.state()['ready'])
    d.fill('keyName', 'ESR test')
    d.click('generate')
    key = wait(lambda: d.state().get('active'))
    assert len(key) == 64
    d.switch(web)

    def prompt(script, *args, close=False):
        before = d.handles()
        d.js("""window.reply = null;
            (EXPR).then(value => window.reply = {value}, e => window.reply = {error:String(e)})
        """.replace('EXPR', script), *args)
        popup, = wait(lambda: d.handles() - before)
        d.switch(popup)
        wait(lambda: d.call('WebDriver:GetCurrentURL').startswith(ui + '#'))
        d.visible('duration')
        assert d.js("return document.getElementById('origin').textContent") == url[:-1]
        if close:
            d.call('WebDriver:CloseWindow')
        else:
            d.fill('duration', '300')
            d.click('allow')
        wait(lambda: popup not in d.handles())
        d.switch(web)
        reply = wait(lambda: d.js('return window.reply'))
        if close:
            assert 'error' in reply, reply
            return
        assert 'value' in reply, reply
        return reply['value']

    prompt('nostr.getPublicKey()', close=True)
    assert prompt('nostr.getPublicKey()') == key
    assert d.js("return Promise.all(Array.from({length:16}, () => nostr.getPublicKey()))") == [key]*16
    event = dict(kind=1, content='テスト🐈', created_at=1, tags=[['t', 'a']])
    signed = prompt('nostr.signEvent(arguments[0])', event)
    assert signed['pubkey'] == key and len(signed['sig']) == 128
    assert all(signed[k] == v for k, v in event.items())
    body = [0, key, event['created_at'], event['kind'], event['tags'], event['content']]
    canonical = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()
    assert signed['id'] == hashlib.sha256(canonical).hexdigest()
    for nip in ('nip04', 'nip44'):
        ciphertext = prompt(f'nostr.{nip}.encrypt(arguments[0], arguments[1])', key, event['content'])
        assert prompt(f'nostr.{nip}.decrypt(arguments[0], arguments[1])', key, ciphertext) == event['content']

    if os.getenv('NOSCON_BENCH') == '1':
        # Include Firefox IPC, excluding the initial permission/handshake.
        times = d.js("""
          const [key, event] = arguments
          return (async () => {
            const measure = async f => {
              const samples = []
              for (let run = 0; run < 6; run++) {
                const start = performance.now()
                for (let i = 0; i < 20; i++) await f()
                if (run) samples.push((performance.now() - start) / 20)
              }
              return samples.sort((a, b) => a - b)[2]
            }
            return {
              getPublicKey: await measure(() => nostr.getPublicKey()),
              signEvent: await measure(() => nostr.signEvent(event)),
              nip44encrypt: await measure(() => nostr.nip44.encrypt(key, event.content))
            }
          })()
        """, key, event)
        print('Warm median ms/call, 5 × 20 sequential calls:', times)

    d.switch(settings)
    d.click('lock')
    wait(lambda: d.state()['locked'])
    d.switch(web)
    assert d.js('return nostr.getPublicKey().then(() => false, () => true)')
    d.switch(settings)
    d.fill('unlockPass', password)
    d.click('unlockButton')
    wait(lambda: not d.state()['locked'])
    assert d.state()['active'] == key

    # A new account must not inherit this site's cached public key or grants.
    # Public test vector only. Never send a real private key to a test driver.
    secret = '0' * 63 + '1'
    pub = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    legacy = json.dumps({'name': 'Legacy', 'privateKey': secret})
    d.visible('migrate')
    d.js("document.getElementById('migrate').open = true")
    d.fill('foxText', legacy)
    d.click('import')
    wait(lambda: d.state().get('active') == pub)
    assert not d.state()['grants']
    storage = d.js("return browser.storage.local.get(null)")
    assert list(storage) == ['vault']
    assert all(v not in json.dumps(storage) for v in (secret, pub, password, url[:-1]))
    d.switch(web)
    assert prompt('nostr.getPublicKey()') == pub
    d.switch(settings)
    d.manage('select', active=pub, id=key)
    d.switch(web)
    assert d.js('return nostr.getPublicKey()') == key
    d.switch(settings)
    d.manage('revoke', active=key, all=True)
    d.switch(web)
    prompt('nostr.getPublicKey()', close=True)


def observe_http(driver, ui, start):
    """Count extension-initiated HTTP channels in this disposable browser.
    No URL paths, payloads, or credentials are collected.
    """
    driver.call('Marionette:SetContext', value='chrome')
    try:
        if start:
            driver.js("""
              const [origin, id] = arguments
              window.netcounts = {ext:0, loop:0}
              window.netwatch = request => {
                const channel = request.QueryInterface(Ci.nsIHttpChannel)
                if (channel.URI.host === '127.0.0.1') ++window.netcounts.loop
                const info = channel.loadInfo
                const principals = [info.loadingPrincipal, info.triggeringPrincipal]
                if (principals.some(p => p && (p.addonId === id || p.origin.startsWith(origin))))
                  ++window.netcounts.ext
              }
              window.Services.obs.addObserver(window.netwatch, 'http-on-modify-request')
            """, ui.rsplit('/', 1)[0], EXT_ID)
        else:
            seen = driver.js("""
              window.Services.obs.removeObserver(window.netwatch, 'http-on-modify-request')
              return window.netcounts
            """)
            print('HTTP(S) observer:', seen)
            assert seen['loop'] >= 2 and seen['ext'] == 0
    finally:
        driver.call('Marionette:SetContext', value='content')


def main():
    if not __debug__:
        raise RuntimeError('Do not disable Python assertions')
    path = ROOT / 'noscon.xpi'
    if not path.exists():
        path = ROOT / 'dist'
    with ThreadingHTTPServer((LOCAL, 0), Site) as site:
        threading.Thread(target=site.serve_forever, daemon=True).start()
        try:
            with run_firefox() as (driver, ui):
                observe_http(driver, ui, True)
                exercise(driver, ui, f'http://{LOCAL}:{site.server_port}/', path)
                observe_http(driver, ui, False)
        finally:
            site.shutdown()
    print('Firefox integration passed')


if __name__ == '__main__':
    main()
