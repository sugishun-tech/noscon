"""Compare with a trusted, locally built nos2x-fox 1.21.0 XPI.

Use only disposable profiles and the fixed public test scalar. The two
extensions run in separate browsers against the same loopback-only page.
"""
from pathlib import Path
import sys
import threading
import time

import firefox as fx

NEW_ID = fx.EXT_ID
OLD_ID = '{fdacee2c-bab4-490d-bc4b-ecdd03d5d68a}'
SECRET = '0' * 63 + '1'
PUB = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
EVENT = dict(kind=1, content='テスト🐈', created_at=1, tags=[['t', 'a']])


def run(old, site, package):
    fx.EXT_ID = OLD_ID if old else NEW_ID
    print(package.name)
    with fx.run_firefox() as (d, ui):
        assert d.call('Addon:Install', path=str(package.resolve()), temporary=True) == fx.EXT_ID
        d.call('WebDriver:Navigate', url=ui.replace('ui.html', 'options.html') if old else ui)
        assert d.js('return browser.runtime.id') == fx.EXT_ID
        host = f'{fx.LOCAL}:{site.server_port}'
        if old:
            grant = {'created_at': int(time.time()), 'level': 20, 'condition': 'forever'}
            p = {'privateKey': SECRET, 'name': 'bench', 'permissions': {host: grant}}
            d.js('return browser.storage.local.set(arguments[0])',
                 dict(profiles={PUB: p}, private_key=SECRET, active_public_key=PUB, pin_enabled=False))
        else:
            d.manage('init', password='passphrase-only-for-bench')
            d.manage('add', name='bench', secret=SECRET)
        d.call('WebDriver:Navigate', url=f'http://{host}/')
        assert d.js('return typeof window.nostr') == 'object'
        for expr in ['nostr.getPublicKey()', 'nostr.signEvent(arguments[1])',
                     'nostr.nip44.encrypt(arguments[0],arguments[1].content)']:
            if old:
                result = d.js('return ' + expr, PUB, EVENT)
            else:
                web = d.call('WebDriver:GetWindowHandle')
                before = d.handles()
                d.js('window.v=null;' + expr + '.then(v=>window.v=v)', PUB, EVENT)
                popup, = fx.wait(lambda: d.handles() - before)
                d.switch(popup)
                d.fill('duration', 'forever')
                d.click('allow')
                fx.wait(lambda: popup not in d.handles())
                d.switch(web)
                result = fx.wait(lambda: d.js('return window.v'))
            if 'getPublic' in expr:
                assert result == PUB
            if 'signEvent' in expr:
                assert result['pubkey'] == PUB and len(result['sig']) == 128
            if 'encrypt' in expr:
                assert len(result) == 132
            samples = d.js('''const call = () => EXPR
              return (async()=>{
                const ret = []
                for(let run=0; run<8; ++run) {
                  const start=performance.now()
                  for(let i=0;i<32;i++) await call()
                  if(run) ret.push((performance.now()-start)/32)
                }
                return ret.sort((a,b)=>a-b)
              })()'''.replace('EXPR', expr), PUB, EVENT)
            print(expr, samples, 'median ms', samples[3])


if __name__ == '__main__':
    if len(sys.argv) != 2 or not __debug__:
        sys.exit('python3 test/compare.py /path/to/trusted-nos2x-fox.xpi')
    with fx.ThreadingHTTPServer((fx.LOCAL, 0), fx.Site) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run(True, server, Path(sys.argv[1]))
            run(False, server, fx.ROOT / 'noscon.xpi')
        finally:
            server.shutdown()
