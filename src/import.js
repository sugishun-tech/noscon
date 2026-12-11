import {parseSecret, publicKey} from './crypto.js'
import {checkName} from './vault.js'

// nos2x-fox 1.21.0: options.tsx exports one profile, not a storage dump.
// Accept both forms. Never copy unrecognized properties into the new vault.
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x)
const bad = () => { throw new Error('nos2x-fox のプロフィール形式または鍵が不正') }

function decode(value, size) {
  if (typeof value !== 'string' || value.length !== 4 * Math.ceil(size / 3)) bad()
  const raw = atob(value)
  if (raw.length !== size || btoa(raw) !== value) bad()
  return Uint8Array.from(raw, c => c.charCodeAt(0))
}

// pinEncryption.ts encrypts the 64 ASCII hex characters, not the 32 raw bytes.
// This old work factor is used only for reading the legacy format.
async function readSecret(value, pin) {
  if (typeof value !== 'string' || value.length > 1024) bad()
  if (!value.trimStart().startsWith('{')) {
    try { return parseSecret(value) } catch { bad() }
  }
  if (typeof pin !== 'string' || !/^\d{4,6}$/.test(pin))
    throw new Error('nos2x-fox の旧 PIN（4～6 桁）が必要')
  const bytes = new TextEncoder().encode(pin)
  let plain
  try {
    const data = JSON.parse(value)
    const salt = decode(data.salt, 16)
    const iv = decode(data.iv, 12)
    const ciphertext = decode(data.ciphertext, 80)
    const raw = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey'])
    const key = await crypto.subtle.deriveKey(
      {name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256'},
      raw, {name: 'AES-GCM', length: 256}, false, ['decrypt'])
    plain = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv}, key, ciphertext))
    return parseSecret(new TextDecoder('utf-8', {fatal: true}).decode(plain))
  } catch {
    throw new Error('nos2x-fox の旧 PIN が違うか、暗号化データが破損')
  } finally {
    bytes.fill(0)
    plain?.fill(0)
  }
}

const methods = ['getPublicKey', 'signEvent', 'nip04.encrypt', 'nip04.decrypt', 'nip44.encrypt', 'nip44.decrypt']
const counts = new Map([[1, 1], [5, 1], [10, 2], [20, 6]])
const durations = new Map([['expirable_5m', 300], ['expirable_1h', 3600], ['expirable_8h', 28800]])

function legacyGrant(host, row, now) {
  if (!object(row) || !counts.has(row.level)) return
  // Old keys were location.host, not origins. Never inherit a grant on HTTP.
  if (host.length > 261 || host === 'constructor' || host === 'prototype' ||
      !/^(?:[a-z0-9.-]+|\[[a-f0-9:.]+\])(?::\d{1,5})?$/.test(host)) return
  // Its onMessageExternal handler also stored moz-extension host UUIDs.
  if (/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(host)) return
  const origin = 'https://' + host
  try {
    // Reject credentials, paths, noncanonical IPs, default port aliases, etc.
    if (new URL(origin).origin !== origin) return
  } catch { return }
  const {created_at: start, condition, duration_seconds: custom} = row
  if (!Number.isSafeInteger(start) || start < 0 || start > Math.round(now / 1000)) return
  let until = 0
  if (condition !== 'forever') {
    const duration = condition === 'expirable_custom' ? custom : durations.get(condition)
    if (!Number.isInteger(duration) || duration < 60 || duration > 366 * 86400) return
    until = (start + duration) * 1000
    if (until <= now) return
  }
  return methods.slice(0, counts.get(row.level)).map(method => ({origin, method, until}))
}

function entries(data) {
  if (!object(data) && !Array.isArray(data)) bad()
  if (data.private_key && data.encrypted_private_key) bad()
  if (Object.hasOwn(data, 'privateKey')) {
    if (Object.hasOwn(data, 'profiles') || data.private_key || data.encrypted_private_key) bad()
    return [[null, data]]
  }
  const list = Object.hasOwn(data, 'profiles') ? data.profiles : data
  if (Array.isArray(list)) {
    if (list.length > 64) bad()
    return list.map(p => [null, p])
  }
  if (!object(list)) bad()
  if (data.private_key || data.encrypted_private_key) {
    if (list === data || !Object.keys(list).length) {
      return [[null, {privateKey: data.encrypted_private_key || data.private_key,
        name: data.name, permissions: data.permissions}]]
    }
  }
  const keys = Object.keys(list)
  if (keys.length > 64 || keys.some(key => !/^[a-f0-9]{64}$/.test(key))) bad()
  return keys.map(key => [key, list[key]])
}

export async function importFox(text, pin = '', includePermissions = false, now = Date.now()) {
  if (typeof text !== 'string' || text.length > 2 * 1024 * 1024 || !Number.isSafeInteger(now)) bad()
  let data
  try { data = JSON.parse(text.trim()) } catch { throw new Error('プロフィールの JSON が不正') }
  const items = entries(data)
  if (!items.length || items.length > 64) throw new Error('一度に読み込めるプロフィールは 1～64 件')
  const profiles = []
  const ids = new Set()
  let skipped = 0
  const activeCopy = data.encrypted_private_key || data.private_key
  let copyId
  try {
    for (const [expected, p] of items) {
      if (!object(p) || (p.name != null && typeof p.name !== 'string')) bad()
      const name = checkName(p.name ?? '')
      const grants = []
      const secret = await readSecret(p.privateKey, pin)
      profiles.push({secret, name, grants})
      const id = publicKey(secret)
      if ((expected !== null && id !== expected) || (Object.hasOwn(p, 'publicKey') && id !== p.publicKey))
        throw new Error('プロフィールの公開鍵と秘密鍵が不一致')
      if (ids.has(id)) throw new Error('インポート内に同じ公開鍵が複数ある')
      ids.add(id)
      // A profile switch copies the same ciphertext. Avoid a second PBKDF2.
      if (activeCopy === p.privateKey) copyId = id
      if (p.permissions == null) continue
      if (!object(p.permissions)) { skipped++; continue }
      let accepted = 0
      for (const host of Object.keys(p.permissions)) {
        const result = includePermissions === true && accepted < 256 && legacyGrant(host, p.permissions[host], now)
        if (result) {
          grants.push(...result)
          accepted++
        } else skipped++
      }
    }
    // Initial PIN setup instead encrypts the active copy with its own salt.
    if (activeCopy && !copyId) {
      const copy = await readSecret(activeCopy, pin)
      try { copyId = publicKey(copy) } finally { copy.fill(0) }
    }
    const active = data.active_public_key ?? copyId ?? ids.values().next().value
    if (copyId && active !== copyId) bad()
    if (!ids.has(active)) throw new Error('選択中の公開鍵に対応するプロフィールがない')
    return {profiles, active, skipped}
  } catch (error) {
    for (const p of profiles) p.secret.fill(0)
    throw error
  }
}
