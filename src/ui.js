const $ = id => document.getElementById(id)
const show = (id,on) => { $(id).hidden = !on }
const text = (id,value) => { $(id).textContent = value }
const val = id => $(id).value
const take = id => {
  const v = val(id)
  $(id).value = ''
  return v
}
const uuid = location.hash.slice(1)
const labels = {
  getPublicKey:'公開鍵の取得',signEvent:'イベントの署名',
  'nip04.encrypt':'NIP-04 で暗号化','nip04.decrypt':'NIP-04 で復号',
  'nip44.encrypt':'NIP-44 で暗号化','nip44.decrypt':'NIP-44 で復号'
}
const kinds = new Map([[0,'プロフィール更新'],[1,'投稿'],[3,'フォロー更新'],[4,'DM'],[5,'削除依頼'],
  [6,'リポスト'],[7,'リアクション'],[13,'シール'],[9734,'Zap 依頼'],[10002,'リレー一覧更新'],
  [22242,'リレー認証'],[27235,'HTTP 認証'],[30023,'長文投稿']])
let current, busy = false, revealTimer, messageTimer
function report(message='',error=false) {
  clearTimeout(messageTimer)
  text('message',message)
  $('message').className = error ? 'error' : ''
  show('message',!!message)
  if (message && !error) messageTimer = setTimeout(()=>report(),8000)
}
async function send(action,params={}) {
  const result = await browser.runtime.sendMessage({action,...params,...(uuid ? {uuid} : {})})
  if (!result?.ok) throw new Error(result?.error ?? '拡張に接続できない。再読み込みして再試行')
  return result.value
}
function conceal() {
  clearTimeout(revealTimer)
  show('secretView',false)
  text('secretView','')
}
function clean() {
  conceal()
  for (const input of document.querySelectorAll('input[type=password],input[type=file]')) input.value = ''
  $('include').checked = false
}
window.addEventListener('pagehide',clean)
window.addEventListener('blur',conceal)
$('manage').ontoggle = () => { if (!$('manage').open) { conceal(); take('checkPass') } }

function bind(id,fn) {
  const element = $(id)
  element.onclick = async () => {
    if (busy) return
    busy = true
    element.disabled = true
    report()
    try {
      const msg = await fn()
      if (typeof msg === 'string') report(msg)
    } catch (e) { report(e.message,true) }
    finally { busy = false; element.disabled = false }
  }
}
function enter(id,button) {
  $(id).onkeydown = e => { if (e.key === 'Enter' && !e.isComposing) $(button).click() }
}
function pair(first,second) {
  const password = take(first)
  if (password !== take(second)) throw new Error('パスフレーズが一致しない')
  return password
}
async function file(id,limit) {
  const value = $(id).files[0]
  if (!value || value.size > limit) throw new Error('ファイルが未選択か、サイズが上限を超過')
  $(id).value = ''
  return value.text()
}
function renderGrants(rows) {
  const list = $('grantList')
  list.replaceChildren()
  show('revokeAll',rows.length)
  if (!rows.length) { list.textContent = '保存した許可なし'; return }
  const account = current.active
  for (const {origin,method,until} of rows) {
    const line = document.createElement('div')
    line.className = 'grant'
    const info = document.createElement('div')
    const host = document.createElement('code')
    host.textContent = origin
    const details = document.createElement('small')
    details.textContent = labels[method]+' ・ '+(until ? new Date(until).toLocaleString('ja-JP')+' まで' : '無期限')
    const revoke = document.createElement('button')
    revoke.textContent = '取り消す'
    revoke.onclick = () => send('revoke',{origin,method,active:account}).catch(e=>report(e.message,true))
    info.append(host,details)
    line.append(info,revoke)
    list.append(line)
  }
}
async function refresh() {
  const data = await send('state')
  const previous = current
  current = data
  const changed = !previous || previous.active !== data.active || previous.locked !== data.locked
  if (changed && data.locked) report()
  show('init',!data.ready)
  show('unlock',data.ready && data.locked)
  show('lock',!data.locked)
  show('settings',!data.locked)
  if (changed) {
    clean()
    for (const details of document.querySelectorAll('details')) details.open = false
    $('keyName').value = ''
    $('renameText').value = ''
    $('profiles').replaceChildren()
    $('grantList').replaceChildren()
    text('hex','')
    text('npub','')
  }
  if (data.locked) {
    text('status',data.ready ? 'ロック中' : '初期設定')
    if (changed) $(data.ready ? 'unlockPass' : 'initPass').focus()
    return
  }
  text('status',new Date(data.deadline).toLocaleTimeString('ja-JP')+' にロック')
  if (changed || previous?.minutes !== data.minutes) $('minutes').value = data.minutes
  show('profile',!!data.active)
  show('permissions',!!data.active)
  if (!data.active) {
    $('newKey').open = true
    $('migrate').open = true
    return
  }
  const p = data.profiles.find(row=>row.id === data.active)
  $('profiles').replaceChildren(...data.profiles.map(row=>
    new Option((row.name || '無題')+'  ·  '+row.id.slice(0,10)+'…'+row.id.slice(-6),row.id,false,row.id === data.active)))
  text('npub',p.npub)
  text('hex',p.id)
  if (changed || previous?.profiles?.find(row=>row.id === p.id)?.name !== p.name) $('renameText').value = p.name
  renderGrants(data.grants)
}

function settings() {
  const account = (action,params) => send(action,{active:current.active,...params})
  bind('initButton',()=>send('init',{password:pair('initPass','initAgain')}))
  bind('restore',async()=>{
    const data = await file('backupFile',4300000)
    await send('restore',{text:data,password:take('restorePass')})
    return '復元完了。サイトごとに許可を再設定'
  })
  bind('unlockButton',()=>send('unlock',{password:take('unlockPass')}))
  enter('initAgain','initButton')
  enter('unlockPass','unlockButton')
  bind('lock',()=>{ clean(); return send('lock') })
  bind('setMinutes',()=>send('minutes',{value:Number(val('minutes'))}))
  bind('changePass',async()=>{
    await send('password',{password:take('current'),next:pair('next','again')})
    return 'パスフレーズを変更。新しいバックアップを保存しておこう'
  })
  bind('backup',async()=>{
    const data = await send('backup')
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([data],{type:'application/json'}))
    a.download = 'noscon-'+new Date().toISOString().slice(0,10)+'.json'
    a.click()
    setTimeout(()=>URL.revokeObjectURL(a.href),5000)
  })
  bind('generate',async()=>{
    if (val('secret')) throw new Error('入力した秘密鍵を登録するか、欄を空にしてから生成')
    await send('generate',{name:val('keyName')})
    return '新しい鍵を生成。暗号化バックアップを保存しておこう'
  })
  bind('add',async()=>{
    await send('add',{name:val('keyName'),secret:take('secret')})
    return '秘密鍵を登録'
  })
  bind('import',async()=>{
    if (val('foxText') && $('foxFile').files.length) throw new Error('貼り付けとファイル選択のどちらか一方を使用')
    const include = $('include').checked
    if (include && !confirm('旧設定の許可を復元すると、この鍵での署名や復号をサイトに許す場合がある。引き継ぐ？')) return
    if (!val('foxText') && !$('foxFile').files.length) throw new Error('プロフィールの JSON を貼り付けるかファイルを選択')
    const data = take('foxText') || await file('foxFile',8388608)
    $('include').checked = false
    const result = await send('import',{text:data,pin:take('pin'),include})
    return result.count+' 件の鍵を追加。許可した操作 '+result.grants+' 件、除外したサイト '+result.skipped+' 件'
  })
  $('profiles').onchange = async () => {
    try { await account('select',{id:val('profiles')}) }
    catch(e) { report(e.message,true); $('profiles').value = current.active }
  }
  bind('copyNpub',()=>navigator.clipboard.writeText($('npub').textContent).then(()=>'公開鍵をコピー'))
  bind('copyHex',()=>navigator.clipboard.writeText(current.active).then(()=>'公開鍵をコピー'))
  bind('rename',()=>account('rename',{name:val('renameText')}))
  bind('delete',async()=>{
    if (!confirm('この秘密鍵とサイト許可を削除する？ バックアップなしでは復旧できない。')) return
    await account('delete',{password:take('checkPass')})
    return '削除完了'
  })
  bind('reveal',async()=>{
    conceal()
    const id = current.active
    const value = await account('reveal',{password:take('checkPass')})
    if (id !== current.active || !document.hasFocus() || !$('manage').open) return
    text('secretView',value)
    show('secretView',true)
    revealTimer = setTimeout(conceal,30000)
  })
  bind('revokeAll',()=>account('revoke',{all:true}))
  const update = () => refresh().catch(e=>report(e.message,true))
  browser.runtime.onMessage.addListener(m=>{ if (m?.changed) update() })
  window.addEventListener('pageshow',e=>{ if (e.persisted) update() })
  update()
}

async function approval() {
  document.body.className = 'approval'
  document.title = 'noscon | 許可の確認'
  const {origin,payload:{method,arg,text:input},name,pubkey} = await send('prompt')
  const event = method === 'signEvent'
  const mismatch = event && arg.pubkey && arg.pubkey !== pubkey
  text('status','サイトからの要求')
  text('operation',labels[method]+(event ? '  ·  kind '+arg.kind+' '+(kinds.get(arg.kind) ?? '') : ''))
  text('origin',origin)
  text('who',(name || '署名用の鍵')+'\n'+pubkey)
  const details = event ? {content:arg.content,kind:arg.kind,created_at:arg.created_at,tags:arg.tags,pubkey:arg.pubkey || pubkey} : {peer:arg,[method.endsWith('.encrypt')?'plaintext':'ciphertext']:input}
  show('preview',method !== 'getPublicKey')
  // Escape directional controls to prevent an untrusted body from visually
  // reordering the JSON or imitating trusted permission text.
  text('preview',JSON.stringify(details,null,2).replace(/[\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu,
    c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0')))
  const warn = () => {
    show('customBox',val('duration') === 'custom')
    const notes = []
    if (mismatch) notes.push('指定された公開鍵が選択中の鍵と異なるため署名できない。')
    if (method.startsWith('nip04')) notes.push('旧方式の NIP-04 は改ざんを検出できない。')
    if (method.endsWith('.decrypt')) notes.push('復号した平文がこのサイトに渡る。')
    if (val('duration') !== 'once') notes.push(event ? '期間中、このサイトはすべての kind に確認なしで署名できる。' :
      '期間中、このサイトはこの操作を確認なしで実行できる。')
    text('warning',notes.join(' '))
  }
  $('duration').onchange = warn
  warn()
  show('prompt',true)
  $('deny').focus({preventScroll:true})
  bind('deny',()=>send('answer',{duration:'deny'}))
  if (!mismatch) {
    $('allow').disabled = false
    bind('allow',()=>{
      const value = val('duration')
      const minutes = Number(val('custom'))
      if (value === 'custom' && (!Number.isInteger(minutes) || minutes < 1 || minutes > 527040))
        throw new Error('1～527040 分の整数を指定')
      return send('answer',{duration:value === 'custom' ? String(minutes*60) : value})
    })
  }
  document.addEventListener('keydown',ev=>{ if (ev.key === 'Escape') $('deny').click() })
}
if (uuid) approval().catch(e=>report(e.message,true))
else settings()
