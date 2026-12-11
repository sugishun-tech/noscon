// Run the actual background entry point with Firefox-shaped, in-memory APIs.
// Each test gets a fresh module scope, isolated ports and a manual clock.
import {test as nodeTest} from 'node:test'
import assert from 'node:assert/strict'
import {verifyEvent} from 'nostr-tools/pure'
import {parseSecret, publicKey} from '../src/crypto.js'

const password = 'test passphrase for background'
const test = (name, fn) => nodeTest(name, {timeout:15000}, fn)
const key = i => String(i).padStart(64, '0')
const id = i => publicKey(parseSecret(key(i)))
const origin = 'https://a.example'
const note = {kind: 1, created_at: 1700000000, tags: [], content: '投稿'}
const event = () => ({addListener(fn) { this.fire = fn }})
const ok = reply => { assert.equal(reply?.ok, true, reply?.error); return reply.value }
const denied = reply => { assert.equal(reply?.ok, false); assert.equal(reply.value, undefined) }
let instance = 0

async function setup(t) {
  let now = 1700000000000, serial = 0
  const timers = new Map()
  t.mock.method(Date, 'now', () => now)
  t.mock.method(performance, 'now', () => now - 1700000000000)
  t.mock.method(globalThis, 'setTimeout', (fn,ms) => {
    timers.set(++serial,{fn,at:now+ms})
    return serial
  })
  t.mock.method(globalThis, 'clearTimeout', n => { timers.delete(n) })
  function advance(ms, run = true) {
    now += ms
    if (run) for (const [n,task] of timers) if (task.at <= now) {
      timers.delete(n)
      task.fn()
    }
  }
  const runtime = {id:'noscon-test', getURL: p => 'moz-extension://test/' + p,
    onMessage:event(), onConnect:event(), sendMessage:async () => {}}
  const sender = {id:runtime.id, url:runtime.getURL('ui.html'), frameId:0, tab:{windowId:1}}
  const local = {async get() { return {vault:structuredClone(this.record)} },
    async set({vault}) {
      if (this.fail) throw new Error('quota')
      this.record = structuredClone(vault)
    }}
  const popups = new Map()
  const windows = {onRemoved:event(), async create({url}) {
    const popup = {url,id:++serial,uuid:new URL(url).hash.slice(1)}
    popups.set(popup.id,popup)
    return {id:popup.id}
  }, async remove(id) { popups.delete(id) }}
  globalThis.browser = {runtime, storage:{local}, windows, browserAction:{onClicked:event()}}
  t.after(() => { delete globalThis.browser })
  await import('../src/background.js?test=' + ++instance)
  const manage = (action, args = {}) => runtime.onMessage.fire({action,...args}, sender)
  const state = async () => ok(await manage('state'))
  const popup = () => {
    assert.equal(popups.size, 1)
    return popups.values().next().value
  }
  const respond = (p,duration,windowId = p.id) => runtime.onMessage.fire(
    {action:duration === undefined ? 'prompt' : 'answer', uuid:p.uuid, duration},
    {...sender,url:p.url,tab:{windowId}})
  function tab(url = origin, changes = {}) {
    const replies = new Map()
    const port = {name:'nip07', sender:{id:runtime.id,url,frameId:0,tab:{id:++serial},...changes},
      onMessage:event(), onDisconnect:event(), disconnect() { this.closed = true; this.onDisconnect.fire?.() },
      postMessage(m) { replies.set(m.id,m) }}
    runtime.onConnect.fire(port)
    let seq = 0
    port.call = async (method = 'getPublicKey', arg, opts = {}) => {
      const n = ++seq
      await port.onMessage.fire({id:n,method,arg,...opts})
      return replies.get(n)
    }
    return port
  }
  ok(await manage('init',{password}))
  ok(await manage('add',{secret:key(1),name:'one'}))
  return {tab,manage,state,popups,popup,respond,advance,local,runtime,windows,sender}
}

test('Management cannot be invoked by web pages, private tabs, frames or another extension', async t => {
  const {tab,runtime,sender,popup,popups,respond,state} = await setup(t)
  for (const changes of [{url:origin},{url:sender.url+'?bad'},{frameId:1},{id:'other'}])
    assert.equal(await runtime.onMessage.fire({action:'backup'}, {...sender,...changes}), undefined)
  for (const changes of [{frameId:1},{id:'other'},{tab:{incognito:true}},{origin:'https://b.example'},{tab:null}])
    assert(tab(origin,changes).closed)
  assert(tab('http://example.org').closed)
  const web = tab()
  denied(await web.call('reveal'))
  const wrongKey = web.call('signEvent',{...note,pubkey:id(2)})
  denied(await respond(popup(),'forever'))
  denied(await wrongKey)
  assert.deepEqual((await state()).grants,[])
  assert.equal(popups.size,0)
})

test('Two sites queue independently. Popup, window, one-shot answer and event stay bound', async t => {
  const {tab,popup,popups,respond,state} = await setup(t)
  const a = tab(origin+'/a'), b = tab('https://b.example')
  const first = a.call('signEvent',note,{origin:'https://spoof.example'})
  const second = b.call()
  const p = popup()
  const details = ok(await respond(p))
  assert.equal(details.origin,origin)
  assert.equal(details.payload.arg.content,note.content)
  assert.equal(details.pubkey,id(1))
  denied(await respond(p,'once',p.id+10))
  denied(await respond(p,'1'))
  ok(await respond(p,'once'))
  const signed = ok(await first)
  assert.equal(signed.pubkey,id(1))
  assert(verifyEvent(signed))
  const q = popup()
  assert.equal(ok(await respond(q)).origin,'https://b.example')
  denied(await respond(p,'once'))
  ok(await respond(q,'deny'))
  denied(await second)
  assert.equal(popups.size,0)
  assert.deepEqual((await state()).grants,[])
})

test('Concurrent tabs share only a matching saved permission until its exact deadline', async t => {
  const {tab,popup,popups,respond,advance,state} = await setup(t)
  const a = tab(), b = tab(origin+'/different')
  const calls = [a.call(), b.call()]
  ok(await respond(popup(),'60'))
  for (const result of await Promise.all(calls)) assert.equal(ok(result),id(1))
  assert.equal(popups.size,0)
  assert.equal((await state()).grants.length,1)
  for (const call of [() => tab(origin+':8443').call(), () => a.call('signEvent',note)]) {
    const pending = call()
    ok(await respond(popup(),'deny'))
    denied(await pending)
  }
  advance(59999)
  assert.equal(ok(await b.call()),id(1))
  advance(1)
  assert.deepEqual((await state()).grants,[])
  const expired = b.call()
  ok(await respond(popup(),'deny'))
  denied(await expired)
})

test('Popup close, port disconnect, timeout and manual lock invalidate pending requests', async t => {
  const {tab,popup,popups,respond,advance,windows,manage,state} = await setup(t)
  const a = tab(), b = tab()
  const first = a.call(), second = b.call()
  const old = popup()
  ok(await respond(old))
  windows.onRemoved.fire(old.id)
  denied(await first)
  b.disconnect()
  assert.equal(await second,undefined)
  assert.equal(popups.size,0)
  const timeout = a.call()
  const p = popup()
  advance(120000)
  denied(await timeout)
  denied(await respond(p,'once'))
  const pending = a.call()
  ok(await manage('lock'))
  denied(await pending)
  denied(await a.call())
  assert.deepEqual(await state(),{ready:true,locked:true})
  ok(await manage('unlock',{password}))
  advance(600000,false) // Simulate a throttled Firefox timer after suspend.
  denied(await a.call())
  assert((await state()).locked)
})

test('Profile switches invalidate pending signatures and isolate persistent grants', async t => {
  const {tab,popup,respond,manage,state} = await setup(t)
  const a = tab()
  const pending = a.call()
  ok(await respond(popup(),'forever'))
  assert.equal(ok(await pending),id(1))
  ok(await manage('add',{secret:key(2)}))
  assert.equal((await state()).active,id(2))
  const second = a.call()
  const old = popup()
  assert.equal(ok(await respond(old)).pubkey,id(2))
  ok(await manage('select',{active:id(2),id:id(1)}))
  denied(await second)
  denied(await respond(old,'once'))
  assert.equal(ok(await a.call()),id(1))
  denied(await manage('rename',{active:id(2),name:'stale'}))
  ok(await manage('revoke',{active:id(1),all:true}))
  const revoked = a.call()
  ok(await respond(popup(),'deny'))
  denied(await revoked)
})

test('Storage errors and duplicate imports cannot partially replace an active profile or grant', async t => {
  const {tab,popup,respond,manage,state,local} = await setup(t)
  const before = await state(), record = local.record
  const text = JSON.stringify([{privateKey:key(2)},{privateKey:key(1)}])
  denied(await manage('import',{text}))
  local.fail = true
  denied(await manage('add',{secret:key(2)}))
  denied(await manage('rename',{active:id(1),name:'lost'}))
  const a = tab(), pending = a.call()
  const p = popup()
  denied(await respond(p,'forever'))
  assert.deepEqual(await state(),before)
  assert.deepEqual(local.record,record)
  local.fail = false
  ok(await respond(p,'deny'))
  denied(await pending)
  const again = a.call()
  ok(await respond(popup(),'once'))
  assert.equal(ok(await again),id(1))
  ok(await manage('add',{secret:key(2)}))
  assert.equal((await state()).active,id(2))
})

test('A storage write completing after an auto-lock never reopens a session', async t => {
  const {tab,manage,state,local,advance} = await setup(t)
  const started = Promise.withResolvers(), gate = Promise.withResolvers()
  const set = local.set.bind(local)
  local.set = async data => {
    started.resolve()
    await gate.promise
    await set(data)
  }
  const writing = manage('rename',{active:id(1),name:'new'})
  await started.promise
  advance(600000)
  gate.resolve()
  ok(await writing)
  assert((await state()).locked)
  denied(await tab().call())
  ok(await manage('unlock',{password}))
  assert.equal((await state()).profiles[0].name,'new')
})

test('Secret and deletion require reauthentication. A fresh restore drops site permissions', async t => {
  const {tab,manage,state,local,popup,respond} = await setup(t)
  for (const action of ['reveal','delete'])
    denied(await manage(action,{active:id(1),password:password+'bad'}))
  const pending = tab().call()
  ok(await respond(popup(),'forever'))
  assert.equal(ok(await pending),id(1))
  const text = ok(await manage('backup'))
  assert(!text.includes(key(1)))
  ok(await manage('lock'))
  denied(await manage('restore',{text,password}))
  delete local.record // Simulate a fresh Firefox profile.
  ok(await manage('restore',{text,password}))
  const restored = await state()
  assert.equal(restored.active,id(1))
  assert.deepEqual(restored.grants,[])
})

test('No approval survives a blocked popup or a mismatched event key', async t => {
  const {tab,windows,respond,popup,state} = await setup(t)
  const client = tab()
  const create = windows.create
  windows.create = async () => { throw new Error('popup blocked') }
  denied(await client.call())
  windows.create = create
  const signed = client.call('signEvent',{...note,pubkey:id(2)})
  const p = popup()
  assert.equal(ok(await respond(p)).payload.arg.pubkey,id(2))
  denied(await respond(p,'forever'))
  denied(await signed)
  assert.deepEqual((await state()).grants,[])
  const again = client.call('signEvent',note)
  ok(await respond(popup(),'once'))
  assert(verifyEvent(ok(await again)))
})
