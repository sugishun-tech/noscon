import {Signer, generate, parseSecret, publicKey, encodeKey, npub} from './crypto.js'
import {importFox} from './import.js'
import {derive, seal, openVault, checkName, alive, wipe, allowedOrigin} from './vault.js'
import {request} from './request.js'

const {runtime, windows, browserAction, storage} = browser
const ui = runtime.getURL('ui.html')
const read = async () => (await storage.local.get('vault')).vault
const fail = message => { throw new Error(message) }
const locked = 'noscon の設定画面でロックを解除してから再試行'
const changed = 'プロフィールまたは許可が変更されたため中止'
let session, signer, timer, epoch = 0, deadline = 0, monotonicEnd = 0
let writes = Promise.resolve()
const grants = new Map()
const queue = []
const active = () => session?.profiles.find(p => p.id === session.active)
const index = (origin,method) => origin + ' ' + method
const notify = () => runtime.sendMessage({changed:true}).catch(()=>{})
const serialized = fn => {
  const task = writes.then(fn)
  writes = task.catch(()=>{})
  return task
}
browserAction.onClicked.addListener(() => runtime.openOptionsPage())

function invalidate() {
  epoch++
  signer?.clear()
  signer = null
  grants.clear()
  for (const job of [...queue]) finish(job,false)
}
function lock() {
  clearTimeout(timer)
  invalidate()
  if (session) wipe(session.profiles)
  session = null
  deadline = 0
  notify()
}
function arm() {
  clearTimeout(timer)
  const ms = session.minutes*60000
  deadline = Date.now()+ms
  monotonicEnd = performance.now()+ms
  timer = setTimeout(lock,ms)
}
function expire() {
  if (session && (Date.now() >= deadline || performance.now() >= monotonicEnd)) lock()
}
function requireSession(token = epoch) {
  expire()
  if (!session) fail(locked)
  if (token !== epoch) fail(changed)
}
function install(next, resetTimer, resetSigner) {
  if (resetSigner) invalidate()
  session = next
  const profile = active()
  if (profile && !signer) signer = new Signer(profile.secret)
  grants.clear()
  for (const g of profile?.grants ?? []) grants.set(index(g.origin,g.method),g.until)
  if (resetTimer) arm()
  notify()
}

// All writes execute on one chain. Do not publish an uncommitted replacement
// to the signer. A timed lock during a storage write must never reopen it.
async function commit(next, {resetTimer=false, resetSigner=true, valid=()=>true}={}) {
  const token = epoch
  const record = await seal(next.material,next)
  expire()
  if (token !== epoch || !valid()) fail(changed)
  try { await storage.local.set({vault:record}) }
  catch { fail('保存に失敗。空き容量を確認') }
  expire()
  // A successful storage write is the commit point. Even if auto-lock ran
  // during the write, report success without republishing the decrypted keys.
  if (token !== epoch) { wipe(next.profiles); return }
  install(next,resetTimer,resetSigner)
}

async function state() {
  expire()
  if (!session) return {ready:(await read()) !== undefined, locked:true}
  return {ready:true,locked:false,deadline,minutes:session.minutes,active:session.active,
    profiles:session.profiles.map(p=>({name:p.name,id:p.id,npub:npub(p.id)})),
    grants:active()?.grants.filter(alive) ?? []}
}
async function reauthenticate(password,token) {
  const check = await openVault(await read(),password)
  wipe(check.profiles)
  requireSession(token)
}
async function add(m,token) {
  let items = [], selected, skipped = 0
  try {
    if (m.action === 'import') {
      const result = await importFox(m.text,m.pin,m.include)
      items = result.profiles
      selected = result.active
      skipped = result.skipped
    } else {
      items.push({name:checkName(m.name ?? ''),grants:[],
        secret:m.action === 'generate' ? generate() : parseSecret(m.secret)})
    }
    requireSession(token)
    if (items.length + session.profiles.length > 64) fail('合計 64 件まで登録可能')
    for (const p of items) {
      p.id = publicKey(p.secret)
      if (session.profiles.some(old=>old.id === p.id)) fail('登録済みの鍵を含むため、全件の追加を中止')
    }
    await commit({...session, profiles:session.profiles.concat(items),active:selected ?? items[0].id})
    return {count:items.length,skipped,grants:items.reduce((sum,p)=>sum+p.grants.length,0)}
  } catch (e) { wipe(items); throw e }
}

async function manage(m) {
  expire()
  const token = epoch
  if (m.action === 'state') return state()
  if (m.action === 'lock') { lock(); return }
  if (['init','unlock','restore'].includes(m.action)) {
    if (session) fail('すでに解除済み')
    const stored = await read()
    if (m.action === 'unlock') {
      if (stored === undefined) fail('先にパスフレーズを設定')
      install(await openVault(stored,m.password),true,true)
    } else {
      if (stored !== undefined) fail('保管庫は作成済み。上書きはできない')
      if (m.action === 'init') {
        await commit({material:await derive(m.password),active:'',minutes:10,profiles:[]},{resetTimer:true})
      } else {
        let record
        try { record = JSON.parse(m.text) } catch { fail('バックアップの JSON が不正') }
        const data = await openVault(record,m.password)
        // A file restored on another profile must not silently authorize sites.
        for (const p of data.profiles) p.grants = []
        try { await commit(data,{resetTimer:true}) } catch (e) { wipe(data.profiles); throw e }
      }
    }
    return
  }
  requireSession()
  if (m.action === 'backup') return JSON.stringify(await read())
  if (['add','generate','import'].includes(m.action)) return add(m,token)
  if (m.action === 'minutes') {
    if (!Number.isInteger(m.value) || m.value < 1 || m.value > 480) fail('1～480 分で指定')
    return commit({...session,minutes:m.value},{resetTimer:true})
  }
  if (m.action === 'password') {
    await reauthenticate(m.password,token)
    const material = await derive(m.next)
    requireSession(token)
    return commit({...session,material},{resetTimer:true})
  }
  const p = active()
  if (!p || m.active !== p.id) fail(changed)
  if (m.action === 'select') {
    if (!session.profiles.some(item=>item.id === m.id)) fail(changed)
    return commit({...session,active:m.id})
  }
  if (m.action === 'reveal' || m.action === 'delete') {
    await reauthenticate(m.password,token)
    if (m.action === 'reveal') return encodeKey('nsec',p.secret)
    const profiles = session.profiles.filter(item=>item !== p)
    await commit({...session,profiles,active:profiles[0]?.id ?? ''})
    p.secret.fill(0)
    return
  }
  if (m.action === 'rename') return replaceProfile({...p,name:checkName(m.name)})
  if (m.action === 'revoke') {
    const rest = p.grants.filter(g=>alive(g) && !m.all && (g.origin !== m.origin || g.method !== m.method))
    return replaceProfile({...p,grants:rest})
  }
  fail('不明な操作')
}
function replaceProfile(next,options) {
  const profiles = session.profiles.map(p=>p.id === next.id ? next : p)
  return commit({...session,profiles},options)
}

function allowed(job) {
  const until = grants.get(index(job.origin,job.payload.method))
  return until === 0 || until > Date.now()
}
function valid(job) {
  return !job.done && job.token === epoch && job.client.live && job.expires > Date.now()
}
function finish(job,ok) {
  if (job.done) return
  job.done = true
  clearTimeout(job.timer)
  queue.splice(queue.indexOf(job),1)
  if (job.windowId != null) windows.remove(job.windowId).catch(()=>{})
  job.resolve(ok)
  queueMicrotask(pump)
}
function pump() {
  const job = queue[0]
  if (!job || job.opening) return
  if (!valid(job) || allowed(job)) return finish(job,valid(job))
  job.opening = windows.create({type:'popup',url:ui+'#'+job.uuid,width:560,height:660})
  job.opening.then(w=>{
    job.windowId = w.id
    if (job.done) windows.remove(w.id).catch(()=>{})
  }).catch(()=>finish(job,false))
}
function ask(client,payload) {
  if (queue.length >= 16 || queue.filter(j=>j.origin === client.origin).length >= 8)
    fail('承認待ちが多すぎるため中止')
  return new Promise(resolve=>{
    const job = {resolve,client,origin:client.origin,payload,token:epoch,
      uuid:crypto.randomUUID(),expires:Date.now()+120000}
    job.timer = setTimeout(()=>finish(job,false),120000)
    queue.push(job)
    pump()
  })
}
windows.onRemoved.addListener(id=>{
  const job = queue[0]
  if (job?.windowId === id) finish(job,false)
})
async function prompt(m,sender) {
  const job = queue[0]
  if (!job || m.uuid !== job.uuid || !job.opening) fail(changed)
  const w = await job.opening
  requireSession(job.token)
  if (!valid(job) || sender.tab?.windowId !== w.id) fail(changed)
  if (m.action === 'prompt') {
    return {origin:job.origin,payload:job.payload,name:active().name,pubkey:signer.pubkey}
  }
  if (m.action !== 'answer') fail('不明な操作')
  if (m.duration === 'deny') return finish(job,false)
  if (wrongKey(job.payload)) { finish(job,false); fail(changed) }
  if (m.duration !== 'once') {
    const seconds = Number(m.duration)
    const until = m.duration === 'forever' ? 0 : Date.now()+seconds*1000
    if (m.duration !== 'forever' && (!Number.isInteger(seconds) || seconds < 60 || seconds > 366*86400))
      fail('許可期間が不正')
    const p = active(), origin = job.origin, method = job.payload.method
    const rest = p.grants.filter(g=>alive(g) && (g.origin !== origin || g.method !== method))
    if (rest.length >= 1536) fail('保存できる許可の上限。不要な許可を削除')
    rest.push({origin,method,until})
    await replaceProfile({...p,grants:rest},{resetSigner:false,valid:()=>valid(job)})
  }
  finish(job,true)
}

// Management and web requests use entirely different entry points. A popup
// must also belong to the window created for this exact one-use token.
runtime.onMessage.addListener((m,sender)=>{
  if (sender.id !== runtime.id || typeof sender.url !== 'string' || sender.frameId > 0) return
  const isUI = sender.url === ui
  const isPrompt = typeof m?.uuid === 'string' && sender.url === ui+'#'+m.uuid
  if (!isUI && !isPrompt) return
  return serialized(()=>isPrompt ? prompt(m,sender) : manage(m))
    .then(value=>({ok:true,value}), e=>({ok:false,error:e.message}))
})

function wrongKey(payload) {
  return payload.method === 'signEvent' && payload.arg.pubkey && payload.arg.pubkey !== signer.pubkey
}
async function serve(client,msg) {
  const payload = request(msg.method,msg.arg,msg.text)
  requireSession()
  if (!signer) fail('noscon に鍵を登録してから再試行')
  const token = epoch
  if (!allowed({origin:client.origin,payload})) {
    if (!await ask(client,payload)) fail('承認が拒否または期限切れ')
    requireSession(token)
    if (!client.live) fail(changed)
  }
  if (wrongKey(payload)) fail('選択中の公開鍵と不一致')
  try { return signer.run(payload) } catch { fail('署名または暗号処理に失敗') }
}
runtime.onConnect.addListener(port=>{
  const s = port.sender
  let url
  try { url = new URL(s.url) } catch { port.disconnect(); return }
  if (s.id !== runtime.id || port.name !== 'nip07' || s.frameId !== 0 || !s.tab ||
      s.tab.incognito || !allowedOrigin(url) || (s.origin && s.origin !== url.origin)) {
    port.disconnect()
    return
  }
  const client = {origin:url.origin,live:true}
  port.onDisconnect.addListener(()=>{
    client.live = false
    for (const job of [...queue]) if (job.client === client) finish(job,false)
  })
  port.onMessage.addListener(async msg=>{
    if (!client.live || !Number.isSafeInteger(msg?.id)) return
    const id = msg.id
    let result
    try { result = {id,ok:true,value:await serve(client,msg)} }
    catch (e) { result = {id,ok:false,error:e.message} }
    if (client.live) { try { port.postMessage(result) } catch {} }
  })
})
