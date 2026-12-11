import {base64} from '@scure/base'
import {bytesToHex} from '@noble/hashes/utils.js'
import {parseSecret, publicKey} from './crypto.js'

const utf8 = new TextEncoder()
const format = 'noscon-1'
const additionalData = utf8.encode(format)
const random = n => crypto.getRandomValues(new Uint8Array(n))
const fail = () => { throw new Error('パスフレーズが違うか、バックアップが破損') }
export const alive = g => g.until === 0 || g.until > Date.now()
export const wipe = profiles => { for (const p of profiles) p.secret.fill(0) }

export async function derive(password, salt = random(16)) {
  if (typeof password !== 'string' || password.trim().length < 12 || password.length > 512 ||
      !password.isWellFormed() || salt.length !== 16) throw new Error('パスフレーズは 12～512 文字で指定')
  const bytes = utf8.encode(password)
  try {
    const raw = await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey'])
    const key = await crypto.subtle.deriveKey(
      {name:'PBKDF2',hash:'SHA-256',iterations:600000,salt},raw,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt'])
    return {key,salt}
  } finally { bytes.fill(0) }
}

// One authenticated record. No plaintext index, grants, or active-key mirror.
export async function seal({key,salt},{profiles,active,minutes}) {
  if (profiles.length > 64 || profiles.some(p=>p.grants.length > 1536 || !p.grants.every(validGrant)) ||
      (profiles.length ? !profiles.some(p=>(p.id ?? publicKey(p.secret)) === active) : active !== '') ||
      !Number.isInteger(minutes) || minutes < 1 || minutes > 480) throw new Error('保存データの形式または件数が不正')
  const iv = random(12)
  const bytes = utf8.encode(JSON.stringify({active,minutes,profiles:profiles.map(p => ({
    name:p.name, secret:bytesToHex(p.secret), grants:p.grants.filter(alive)
  }))}))
  try {
    if (bytes.length > 3*1024*1024) throw new Error('保存容量を超過。サイトの許可を減らして再試行')
    const box = await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,bytes)
    return {format,salt:base64.encode(salt),iv:base64.encode(iv),box:base64.encode(new Uint8Array(box))}
  } finally { bytes.fill(0) }
}

export function checkName(name) {
  if (typeof name !== 'string' || name.length > 80 || !name.isWellFormed() ||
      /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(name))
    throw new Error('プロフィール名は制御文字を除き 80 文字まで')
  return name.trim()
}
function validGrant(g) {
  if (typeof g.origin !== 'string' || g.origin.length > 300 ||
      !Number.isSafeInteger(g.until) || g.until < 0 ||
      !['signEvent','getPublicKey','nip04.encrypt','nip04.decrypt','nip44.encrypt','nip44.decrypt'].includes(g.method))
    return false
  const url = new URL(g.origin)
  return allowedOrigin(url) && url.origin === g.origin
}
export function allowedOrigin(url) {
  if (url.origin.length > 300) return false
  return url.protocol === 'https:' || (url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
}

export async function openVault(record,password) {
  let bytes
  const profiles = []
  try {
    if (record.format !== format || record.salt.length !== 24 || record.iv.length !== 16 ||
        typeof record.box !== 'string' || record.box.length > 4200000) fail()
    const material = await derive(password,base64.decode(record.salt))
    const iv = base64.decode(record.iv)
    if (iv.length !== 12) fail()
    bytes = new Uint8Array(await crypto.subtle.decrypt(
      {name:'AES-GCM',iv,additionalData},material.key,base64.decode(record.box)))
    const data = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
    if (!Array.isArray(data.profiles) || data.profiles.length > 64 ||
        !Number.isInteger(data.minutes) || data.minutes < 1 || data.minutes > 480) fail()
    const keys = new Set()
    for (const p of data.profiles) {
      if (!Array.isArray(p.grants) || p.grants.length > 1536 || !p.grants.every(validGrant)) fail()
      const profile = {name:checkName(p.name),grants:p.grants.filter(alive),secret:parseSecret(p.secret)}
      profiles.push(profile)
      profile.id = publicKey(profile.secret)
      if (keys.has(profile.id)) fail()
      keys.add(profile.id)
    }
    if (keys.size ? !keys.has(data.active) : data.active !== '') fail()
    return {material,profiles,active:data.active,minutes:data.minutes}
  } catch {
    wipe(profiles)
    fail()
  } finally { bytes?.fill(0) }
}
