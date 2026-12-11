import {test} from 'node:test'
import assert from 'node:assert/strict'
import {createCipheriv, createECDH, pbkdf2Sync, randomBytes} from 'node:crypto'
import {importFox} from '../src/import.js'

const sk = '1'.padStart(64, '0'), sk2 = '2'.padStart(64, '0')
const pub = key => createECDH('secp256k1').setPrivateKey(key, 'hex').getPublicKey('hex', 'compressed').slice(2)
const id = pub(sk), id2 = pub(sk2), pin = '001234'
const t = 1700000000, now = t * 1000 + 700
const grant = {condition: 'forever', created_at: t, level: 10}
const fox = (value, include = false) => importFox(JSON.stringify(value), pin, include, now)

// Independent fixture using the original nos2x-fox/src/pinEncryption.ts wire format.
function encrypt(key) {
  const salt = randomBytes(16), iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', pbkdf2Sync(pin, salt, 100000, 32, 'sha256'), iv)
  const ciphertext = Buffer.concat([cipher.update(key, 'utf8'), cipher.final(), cipher.getAuthTag()])
  return JSON.stringify({salt: salt.toString('base64'), iv: iv.toString('base64'), ciphertext: ciphertext.toString('base64')})
}

test('Export copies a single profile. Exclude relays, links and all permissions by default', async () => {
  const data = {privateKey: sk, name: ' 花子 ', relays: {'wss://example.org': {read: true}},
    nostr_link_handler_url: 'https://example.net/%s', permissions: {'example.org': grant}}
  const out = await importFox('\ufeff' + JSON.stringify(data))
  assert.deepEqual(out, {active: id, skipped: 1,
    profiles: [{name: '花子', secret: new Uint8Array(Buffer.from(sk, 'hex')), grants: []}]})
  assert.equal((await fox(data, 'true')).profiles[0].grants.length, 0)
})

test('Batch, map, legacy private_key and storage dump preserve the intended active identity', async () => {
  const p = {privateKey: sk}, p2 = {privateKey: sk2, name: '予備'}
  const profiles = {[id]: p, [id2]: p2}
  for (const input of [profiles, [p, p2], {profiles: [p, p2]}]) {
    const out = await fox(input)
    assert.equal(out.active, id)
    assert.equal(out.profiles.length, 2)
    assert.equal(out.profiles[1].name, '予備')
  }
  for (const input of [{private_key: sk2}, {profiles: {}, private_key: sk2},
    {profiles, private_key: sk2}, {profiles, active_public_key: id2},
    {profiles, private_key: sk2, active_public_key: id2, open_prompts: 'untrusted'}])
    assert.equal((await fox(input)).active, id2)
})

test('Old PIN works without an accompanying public key and supports separately encrypted active copies', async () => {
  const p = {privateKey: encrypt(sk)}, p2 = {privateKey: encrypt(sk2)}
  assert.equal((await fox(p)).active, id)
  assert.equal((await fox({encrypted_private_key: p2.privateKey})).active, id2)
  const storage = {pin_enabled: true, profiles: {[id]: p, [id2]: p2},
    active_public_key: id2, encrypted_private_key: encrypt(sk2)}
  const result = await fox(storage)
  assert.equal(result.active, id2)
  assert.deepEqual(result.profiles.map(p => Buffer.from(p.secret).toString('hex')), [sk, sk2])
})

test('Wrong, missing or corrupt PIN data fails the entire batch without echoing inputs', async () => {
  const encrypted = encrypt(sk)
  const json = JSON.stringify([{privateKey: sk2}, {privateKey: encrypted}])
  for (const wrong of ['', '1234', '000000', '00123x'])
    await assert.rejects(importFox(json, wrong), /旧 PIN/)
  const data = JSON.parse(encrypted)
  const changed = Buffer.from(data.ciphertext, 'base64')
  changed[78] ^= 1
  for (const edit of [{ciphertext: changed.toString('base64')}, {iv: 'AAA='}, {salt: null}])
    await assert.rejects(fox({privateKey: JSON.stringify({...data, ...edit})}), /旧 PIN/)
  for (const value of [json.slice(0, -2), JSON.stringify({privateKey: sk + 'x'})])
    await assert.rejects(importFox(value), e => !e.message.includes(sk) && !e.message.includes(pin))
})

test('Permission levels expand per method, retain original expirations, and narrow to HTTPS', async () => {
  const permissions = {
    'example.com': grant,
    'a.example:8443': {...grant, condition: 'expirable_5m', level: 1, created_at: t + 1},
    'b.example': {...grant, condition: 'expirable_1h', level: 5},
    '[::1]:444': {...grant, condition: 'expirable_8h', level: 20},
    'c.example': {...grant, condition: 'expirable_custom', level: 1, duration_seconds: 64, created_at: t - 63}
  }
  const {profiles: [{grants}], skipped} = await fox({privateKey: sk, permissions}, true)
  assert.equal(skipped, 0)
  assert.deepEqual(grants, [
    {origin: 'https://example.com', method: 'getPublicKey', until: 0},
    {origin: 'https://example.com', method: 'signEvent', until: 0},
    {origin: 'https://a.example:8443', method: 'getPublicKey', until: (t + 301) * 1000},
    {origin: 'https://b.example', method: 'getPublicKey', until: (t + 3600) * 1000},
    ...['getPublicKey', 'signEvent', 'nip04.encrypt', 'nip04.decrypt', 'nip44.encrypt', 'nip44.decrypt']
      .map(method => ({origin: 'https://[::1]:444', method, until: (t + 28800) * 1000})),
    {origin: 'https://c.example', method: 'getPublicKey', until: (t + 1) * 1000}
  ])
})

test('Malformed, expired or noncanonical permissions never become active grants', async () => {
  const hosts = ['trusted.test@evil.test', 'a.test:443', 'a.test/', 'a.test#x', 'a.test\\bad.test',
    'https://a.test', 'http://a.test', '127.1', '*.example', 'constructor', '__proto__', '%61.test', 'a.test\n',
    'fdacee2c-bab4-490d-bc4b-ecdd03d5d68a']
  const permissions = Object.fromEntries(hosts.map(host => [host, grant]))
  const edits = [{level: '20'}, {level: 21}, {condition: 'single'}, {condition: 'no'}, {condition: 'toString'},
    {created_at: t + 2}, {created_at: null}, {condition: 'expirable_5m', created_at: t - 300},
    ...[59, 70.5, '60', 366 * 86400 + 1].map(duration_seconds => ({condition: 'expirable_custom', duration_seconds}))]
  edits.forEach((edit, i) => { permissions['bad' + i + '.test'] = {...grant, ...edit} })
  const out = await fox({privateKey: sk, permissions}, true)
  assert.equal(out.skipped, hosts.length + edits.length)
  assert.deepEqual(out.profiles[0].grants, [])
  assert.equal(Object.hasOwn(Object.prototype, 'level'), false)
})

test('Ambiguous profiles, invalid keys and inconsistent active identities fail closed', async () => {
  const p = {privateKey: sk}
  for (const invalid of [null, 'x', {}, [], [p, p], {privateKey: '0'.repeat(64)}, {[id2]: p},
    {...p, publicKey: id2}, {profiles: {[id]: p}, active_public_key: id2}, {...p, profiles: {[id]: p}},
    {private_key: sk, encrypted_private_key: sk2},
    {profiles: [p, {privateKey: sk2}], active_public_key: id, private_key: sk2},
    {profiles: null}, {...p, name: 'abc\u202eX'}, {...p, name: 'x'.repeat(81)}, Array(65).fill(p)])
    await assert.rejects(fox(invalid))
  await assert.rejects(importFox(' '.repeat(2 * 1024 * 1024) + JSON.stringify(p)))
})

test('Limit accepted grants to 256 hosts per identity', async () => {
  const permissions = Object.fromEntries(Array.from({length: 257}, (_, i) => [i + '.test', {...grant, level: 20}]))
  const out = await fox({privateKey: sk, permissions}, true)
  assert.equal(out.profiles[0].grants.length, 256 * 6)
  assert.equal(out.skipped, 1)
})
