import { request } from './request.js'

// Firefox Xrays and cloneInto let us skip a MAIN script and postMessage.
// The only page-visible functions have fixed operation names. No port,
// extension objects, exceptions or extension Promise instances cross over.
if (window.top === window && window.origin !== 'null') {
  let port, calls, serial = 0, hidden = false
  function close() {
    port = undefined
    if (!calls.size) return
    const pending = calls
    calls = new Map()
    for (const {reject} of pending.values()) {
      try { reject(new window.Error('noscon disconnected')) } catch { /* dead page */ }
    }
  }
  function connect() {
    const p = browser.runtime.connect({name:'nip07'})
    p.onDisconnect.addListener(() => { if (p === port) close() })
    p.onMessage.addListener(({id,ok,value,error}) => {
      const entry = calls.get(id)
      if (!entry || p !== port) return
      calls.delete(id)
      if (!ok) entry.reject(new window.Error(error))
      else entry.resolve(typeof value === 'string' ? value : cloneInto(value,window))
    })
    return p
  }
  function init() {
    calls = new Map()
    window.addEventListener('pagehide', ev => {
      if (!ev.isTrusted) return
      hidden = true
      try { port?.disconnect() } finally { close() }
    })
    window.addEventListener('pageshow', ev => { if (ev.isTrusted) hidden = false })
  }
  function call(method,arg,text) {
    return new window.Promise((resolve,reject) => {
      const id = ++serial
      try {
        if (!calls) init()
        const payload = request(method, arg, text)
        if (hidden || calls.size >= 128) throw new Error()
        port ??= connect()
        calls.set(id,{resolve,reject})
        port.postMessage({id,...payload})
      } catch {
        calls.delete(id)
        reject(new window.Error('noscon: invalid or unavailable request'))
      }
    })
  }
  const nip = name => ({
    encrypt: (key,data) => call(name+'.encrypt',key,data),
    decrypt: (key,data) => call(name+'.decrypt',key,data)
  })
  const api = {
    getPublicKey: () => call('getPublicKey'),
    getRelays: () => new window.Promise(resolve => resolve(cloneInto({},window))),
    signEvent: event => call('signEvent',event),
    nip04: nip('nip04'), nip44: nip('nip44')
  }
  window.wrappedJSObject.nostr = cloneInto(api,window,{cloneFunctions:true})
}
