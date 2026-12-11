import {test} from 'node:test'
import assert from 'node:assert/strict'
import {createCipheriv, pbkdf2Sync, randomBytes} from 'node:crypto'
import {alive, allowedOrigin, checkName, derive, openVault, seal, wipe} from '../src/vault.js'
import {parseSecret, publicKey} from '../src/crypto.js'

const password = '移行テストにだけ使う password 123'
const sk = '1'.padStart(64, '0'), sk2 = '2'.padStart(64, '0')
const id = publicKey(parseSecret(sk)), id2 = publicKey(parseSecret(sk2))
const grant = {method: 'signEvent', origin: 'https://example.org:8443', until: 0}
const expired = {...grant, method: 'nip04.decrypt', until: 1}
const future = {...grant, method: 'nip44.encrypt', until: Date.now() + 3600000}
const error = /^Error: パスフレーズが違うか、バックアップが破損$/
const profile = {secret: sk, name: '仕事', grants: [grant]}
const state = {active: id, minutes: 10, profiles: [profile]}
const live = () => ({...state, profiles: [{...profile, id, secret: parseSecret(sk)}]})
const material = derive(password)

test('Vault uses fresh salts, nonextractable AES keys and fresh IVs even on repeated saves', async () => {
  const [a, b] = await Promise.all([material, derive(password)])
  assert.equal(a.key.extractable, false)
  assert.equal(a.key.algorithm.name, 'AES-GCM')
  assert.equal(a.key.algorithm.length, 256)
  assert.equal(a.salt.length, 16)
  assert.notDeepEqual(a.salt, b.salt)
  const first = await seal(a, live())
  const second = await seal(a, live())
  assert.deepEqual(Object.keys(first).sort(), ['box', 'format', 'iv', 'salt'])
  assert.equal(first.format, 'noscon-1')
  assert.notEqual(first.iv, second.iv)
  assert.notEqual(first.box, second.box)
  for (const text of [password, sk, id, profile.name, grant.origin, grant.method])
    assert(!JSON.stringify(first).includes(text))
})

test('Restore keys, active selection and only live grants. Wipe clears every secret buffer', async () => {
  const input = live()
  input.profiles[0].grants = [grant, expired, future]
  input.profiles.push({secret: parseSecret(sk2), id: id2, name: '個人', grants: []})
  input.active = id2
  const out = await openVault(await seal(await material, input), password)
  assert.deepEqual(out.profiles, [{...input.profiles[0], grants: [grant, future]}, input.profiles[1]])
  assert.equal(out.active, id2)
  assert.equal(out.minutes, 10)
  assert.equal(alive(expired), false)
  assert.equal(alive(grant), true)
  assert.equal(alive(future), true)
  wipe(out.profiles)
  assert(out.profiles.every(p => p.secret.every(v => v === 0)))
  assert.equal(input.profiles[0].secret[31], 1)
  wipe(input.profiles)
})

test('Wrong passphrase and mutations to salt, nonce, ciphertext or authentication tag fail uniformly', async () => {
  const record = await seal(await material, live())
  await assert.rejects(openVault(record, password + 'X'), error)
  for (const [field, offset] of [['salt', 0], ['iv', 1], ['box', 2], ['box', -1]]) {
    const bytes = Buffer.from(record[field], 'base64')
    bytes[offset < 0 ? bytes.length - 1 : offset] ^= 1
    await assert.rejects(openVault({...record, [field]: bytes.toString('base64')}, password), error)
  }
  for (const edit of [{format: 'noscon-2'}, {iv: 'AA=='}, {salt: null}, {box: 3}, {box: 'x'.repeat(4200001)}])
    await assert.rejects(openVault({...record, ...edit}, password), error)
})

// Produce authenticated test data independently. Invalid inner states must
// reach the schema checks even when the writer rejects them in the future.
const salt = randomBytes(16)
const aes = pbkdf2Sync(password, salt, 600000, 32, 'sha256')
function fixture(data) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', aes, iv)
  cipher.setAAD(Buffer.from('noscon-1'))
  const box = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final(), cipher.getAuthTag()])
  return {format: 'noscon-1', salt: salt.toString('base64'), iv: iv.toString('base64'), box: box.toString('base64')}
}
const load = patch => openVault(fixture({...state, ...patch}), password)

test('Independent backup fixture decrypts and expired permissions are pruned on read', async () => {
  const out = await load({minutes: 480, profiles: [{...profile, grants: [expired, grant]}]})
  assert.deepEqual(out.profiles, live().profiles)
  assert.equal(out.minutes, 480)
  assert.deepEqual((await load({active: '', profiles: [], minutes: 1})).profiles, [])
})

test('Reject a wrong active key, invalid scalar, repeated x-only identity and out-of-range limits', async () => {
  // The scalar n-1 has the same x-only public key as 1.
  const opposite = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140'
  assert.equal(publicKey(parseSecret(opposite)), id)
  const profiles = Array.from({length: 65}, (_, i) => ({...profile, secret: (i + 1).toString(16).padStart(64, '0')}))
  const grants = Array.from({length: 1537}, (_, i) => ({...grant, origin: 'https://host-' + i + '.example'}))
  for (const patch of [
    {active: id2}, {profiles: []}, {profiles: [{...profile, secret: '0'.repeat(64)}]},
    {profiles: [profile, {...profile, secret: opposite}]}, {profiles},
    {minutes: 0}, {minutes: 481}, {minutes: 1.2},
    {profiles: [{...profile, name: 'abc\u202e'}]}, {profiles: [{...profile, grants}]}
  ]) await assert.rejects(load(patch), error)
})

test('A valid GCM tag never bypasses the site, method and expiration checks', async () => {
  for (const edit of [{origin: 'http://example.org'}, {origin: 'https://trusted.example@evil.example'},
    {origin: 'https://example.org/path'}, {method: 'getCachedPin'}, {until: -1}, {until: '0'}])
    await assert.rejects(load({profiles: [{...profile, grants: [{...grant, ...edit}]}]}), error)
  const grants = ['getPublicKey','signEvent','nip04.encrypt','nip04.decrypt','nip44.encrypt','nip44.decrypt']
    .map(method => ({...grant, method, origin: 'http://localhost:8000'}))
  assert.deepEqual((await load({profiles: [{...profile, grants}]})).profiles[0].grants, grants)
})

test('Password, salt, profile names and HTTP exceptions are bounded', async () => {
  for (const value of [null, '短い', '   12345678901   ', 'a'.repeat(513), 'a'.repeat(15) + '\ud800'])
    await assert.rejects(derive(value), /パスフレーズ/)
  await assert.rejects(derive(password, new Uint8Array(15)), /パスフレーズ/)
  assert.equal(checkName('  名前  '), '名前')
  assert.equal(checkName('名'.repeat(80)).length, 80)
  for (const value of [42, null, 'a'.repeat(81), 'a\0', 'b\n', '\u0085', 'abc\u202e', '\u2066'])
    assert.throws(() => checkName(value), /プロフィール名/)
  for (const url of ['https://example.org', 'http://localhost:8080', 'http://127.0.0.1:31337'])
    assert(allowedOrigin(new URL(url)))
  for (const url of ['http://localhost.example', 'http://127.0.0.1.example', 'http://localhost@example.org',
    'http://example.org', 'file:///tmp/index.html', 'data:,test', 'moz-extension://example.org'])
    assert(!allowedOrigin(new URL(url)))
})

test('Reject states that cannot be reopened before committing any ciphertext', async () => {
  const {profiles} = live()
  for (const patch of [{minutes:0}, {active:id2}, {profiles:[]}, {profiles:Array(65).fill(profiles[0])}])
    await assert.rejects(seal(await material, {...live(), ...patch}))
  const origin = 'https://' + ('host.'.repeat(60)) + 'example'
  assert.equal(allowedOrigin(new URL(origin)),false)
  for (const grants of [[{...grant, origin}], Array(1537).fill(grant)]) {
    profiles[0].grants = grants
    await assert.rejects(seal(await material, {...live(),profiles}))
  }
})
