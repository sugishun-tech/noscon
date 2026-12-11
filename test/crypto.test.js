import {test} from 'node:test'
import assert from 'node:assert/strict'
import {getEventHash, getPublicKey, verifyEvent} from 'nostr-tools/pure'
import {nsecEncode, npubEncode} from 'nostr-tools/nip19'
import * as nip04 from 'nostr-tools/nip04'
import * as nip44 from 'nostr-tools/nip44'
import {Signer, encodeKey, generate, npub, parseSecret, publicKey} from '../src/crypto.js'
import {eventInput, request} from '../src/request.js'

const scalar = n => parseSecret(n.toString(16).padStart(64, '0'))
const alice = scalar(1), bob = scalar(2), carol = scalar(3)
const pub = getPublicKey(alice), peer = getPublicKey(bob)
const event = {kind: 1, created_at: 1700000000, tags: [['p', peer]], content: '投稿 "📜"\n\u0000'}

test('Secret scalar bounds, hex and NIP-19 round trips', () => {
  assert.equal(publicKey(alice), '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
  const largest = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140'
  for (const sk of [alice, parseSecret(largest), generate()]) {
    const hex = Buffer.from(sk).toString('hex')
    assert.deepEqual(parseSecret(' ' + hex.toUpperCase() + '\n'), sk)
    assert.deepEqual(parseSecret(nsecEncode(sk)), sk)
    assert.equal(encodeKey('nsec', sk), nsecEncode(sk))
    assert.equal(npub(publicKey(sk)), npubEncode(getPublicKey(sk)))
  }
  const key = nsecEncode(alice)
  for (const bad of [null, 1, '', '0'.repeat(64), largest.slice(0, 63) + '1', 'f'.repeat(64),
    'a'.repeat(63), 'b'.repeat(65), '00'.repeat(31) + 'zz', npub(pub),
    encodeKey('nsec', new Uint8Array(31)), encodeKey('nsec', new Uint8Array(32)),
    'N' + key.slice(1), key.slice(0, -1) + (key.endsWith('q') ? 'p' : 'q')])
    assert.throws(() => parseSecret(bad))
})

test('NIP-01 hash and signature verify after serialization, with no caller fields or mutation', () => {
  const signer = new Signer(alice)
  assert.equal(signer.run(request('getPublicKey')), pub)
  for (const pubkey of [undefined, '', pub]) {
    const original = {...structuredClone(event), pubkey, sig: 'fake', id: 'fake', extra: 5}
    const before = structuredClone(original)
    const input = request('signEvent', original)
    const signed = signer.run(input)
    assert.deepEqual(original, before)
    original.tags[0][1] = 'changed'
    assert.deepEqual(signed, {...event, pubkey: pub, id: getEventHash({...event, pubkey: pub}), sig: signed.sig})
    // verifyEvent caches its boolean on the object. Check fresh wire copies for each assertion.
    const wire = JSON.stringify(signed)
    assert.equal(verifyEvent(JSON.parse(wire)), true)
    assert.equal(verifyEvent({...JSON.parse(wire), content: 'edited'}), false)
    assert.equal(verifyEvent({...JSON.parse(wire), sig: '0'.repeat(128)}), false)
  }
  assert.throws(() => signer.run(request('signEvent', {...event, pubkey: peer})))
  signer.clear()
})

test('Only validated NIP-01 fields and supported methods can cross the request boundary', () => {
  assert.deepEqual(request('getPublicKey', {origin: 'fake', grants: ['*']}), {method: 'getPublicKey'})
  for (const name of ['lock', 'unlock', 'import', 'approve', 'constructor', '__proto__', ['signEvent']])
    assert.throws(() => request(name, event))
  for (const field of [
    {kind: '1'}, {kind: -1}, {kind: 65536}, {kind: NaN}, {kind: 1.5},
    {created_at: -1}, {created_at: 0.5}, {created_at: 2 ** 53}, {created_at: Infinity},
    {content: {}}, {pubkey: false}, {pubkey: pub + '0'}, {pubkey: 'g'.repeat(64)},
    {tags: {}}, {tags: ['p']}, {tags: [[]]}, {tags: [['p', 2]]}, {tags: [Array(1)]},
    {tags: [Array(32769).fill('')]}, {tags: Array(8193).fill(['p'])},
    {content: 'a'.repeat(1 << 20), tags: [['x']]}
  ]) assert.throws(() => eventInput({...event, ...field}))
  for (const invalid of [undefined, [], null, '']) assert.throws(() => eventInput(invalid))
  eventInput({kind: 0, created_at: 0, content: '', tags: []})
  eventInput({kind: 65535, created_at: Number.MAX_SAFE_INTEGER, content: 'a'.repeat(1 << 20),
    tags: Array(8192).fill(['', '', '', ''])})
})

test('NIP-04 interoperates in both directions and rejects malformed IV framing', () => {
  const s = new Signer(alice)
  for (const text of ['', '1234567890123456', 'メッセージ🔐\n\0']) {
    const outgoing = s.run(request('nip04.encrypt', peer, text))
    assert.equal(nip04.decrypt(bob, pub, outgoing), text)
    assert.notEqual(s.run(request('nip04.encrypt', peer, text)), outgoing)
    const incoming = nip04.encrypt(bob, pub, text)
    assert.equal(s.run(request('nip04.decrypt', peer, incoming)), text)
    for (const bad of ['', 'AA==?iv=AAA=', incoming + '?iv=', incoming.slice(0, -1)])
      assert.throws(() => s.run(request('nip04.decrypt', peer, bad)))
  }
  s.clear()
})

test('NIP-44 v2 authenticates messages and handles padding and extended-length boundaries', () => {
  const s = new Signer(alice)
  const key = nip44.getConversationKey(bob, pub)
  for (const text of ['x', 'あ\n🔏', 'x'.repeat(32), 'x'.repeat(33), 'x'.repeat(65535),
    'x'.repeat(65536), '文'.repeat(131072)]) {
    const outgoing = s.run(request('nip44.encrypt', peer, text))
    assert.equal(nip44.decrypt(outgoing, key), text)
    const incoming = nip44.encrypt(text, key)
    assert.equal(s.run(request('nip44.decrypt', peer, incoming)), text)
  }
  const body = s.run(request('nip44.encrypt', peer, 'test'))
  assert.notEqual(s.run(request('nip44.encrypt', peer, 'test')), body)
  for (const offset of [0, 1, 33, -1]) {
    const bytes = Buffer.from(body, 'base64')
    bytes[offset < 0 ? bytes.length - 1 : offset] ^= 1
    assert.throws(() => s.run(request('nip44.decrypt', peer, bytes.toString('base64'))))
  }
  assert.throws(() => s.run(request('nip44.decrypt', getPublicKey(carol), body)))
  s.clear()
})

test('NIP-04/44 input size, key format, off-curve and empty-message checks', () => {
  for (const protocol of ['nip04', 'nip44']) {
    for (const op of ['encrypt', 'decrypt']) {
      const method = protocol + '.' + op
      for (const bad of [null, {}, peer.substring(1), '1'.repeat(65), npub(pub)])
        assert.throws(() => request(method, bad, 'test'))
      assert.throws(() => request(method, peer, {}))
      assert.throws(() => request(method, peer, 'x'.repeat(op === 'encrypt' ? 131073 : 600001)))
    }
    const signer = new Signer(alice)
    assert.throws(() => signer.run(request(protocol + '.encrypt', '0'.repeat(64), 'x')))
    signer.clear()
  }
  assert.throws(() => request('nip44.encrypt', peer, ''))
})

test('Peer cache churn, account isolation, secret ownership and lock', () => {
  const copy = alice.slice(), s = new Signer(copy)
  copy.fill(0)
  const ciphertext = nip44.encrypt('test', nip44.getConversationKey(bob, pub))
  const decrypt = request('nip44.decrypt', peer, ciphertext)
  assert.equal(s.run(decrypt), 'test')
  for (let i = 3; i <= 68; i++) s.run(request('nip44.encrypt', getPublicKey(scalar(i)), 'x'))
  assert.equal(s.run(decrypt), 'test')
  const other = new Signer(carol)
  assert.throws(() => other.run(decrypt))
  s.clear()
  for (const input of [decrypt, request('getPublicKey'), request('signEvent', event),
    request('nip04.encrypt', peer, 'test'), request('nip44.encrypt', peer, 'test')])
    assert.throws(() => s.run(input))
  assert.equal(other.run(request('getPublicKey')), getPublicKey(carol))
  other.clear()
})

test('Clearing a signer twice leaves it sealed', () => {
  const signer = new Signer(alice)
  signer.clear()
  signer.clear()
  assert.throws(() => signer.run(request('getPublicKey')))
})
