// CPU microbenchmark of two hot paths, independent of IPC, unlock, UI and disk.
// Fixed public test fixtures only. Do not use these keys for real accounts.
import {performance} from 'node:perf_hooks'
import {finalizeEvent, getPublicKey} from 'nostr-tools/pure'
import {encrypt, getConversationKey} from 'nostr-tools/nip44'
import {Signer} from '../src/crypto.js'
import {request} from '../src/request.js'

const sk = new Uint8Array(32).fill(0x11)
const peer = getPublicKey(new Uint8Array(32).fill(0x22))
const signer = new Signer(sk)
const message = 'hello nostr'
const event = {kind: 1, created_at: 1700000000, tags: [['p', peer]], content: message}
const sign = request('signEvent', event)
const dm = request('nip44.encrypt', peer, message)
const warmup = 32, rounds = 7, iterations = 64

function measure(fn) {
  const start = performance.now()
  for (let i = 0; i < iterations; i++) fn()
  return (performance.now() - start) / iterations
}

function compare(name, legacy, current) {
  const variants = [legacy, current]
  const timings = [[], []]
  for (let i = 0; i < warmup; i++) {
    legacy()
    current()
  }
  for (let round = 0; round < rounds; round++) {
    // Alternate order to limit bias from runtime warmup and CPU load.
    for (const index of round % 2 ? [1, 0] : [0, 1])
      timings[index].push(measure(variants[index]))
  }
  const [oldMs, newMs] = timings.map(times => times.sort((a, b) => a - b)[rounds >> 1])
  console.log(name, 'legacy model', oldMs.toFixed(4), 'ms/op, noscon', newMs.toFixed(4),
    'ms/op, ratio', (oldMs / newMs).toFixed(2) + 'x')
}

console.log('Node', process.version, process.platform, process.arch,
  'CPU only, warmup', warmup, 'then median of', rounds, 'batches of', iterations)
// nos2x-fox 1.21.0 background.ts derives the public key before finalizeEvent.
// finalizeEvent writes to its argument, so give it a fresh event each time.
compare('signEvent', () => {
  getPublicKey(sk)
  return finalizeEvent({...event}, sk)
}, () => signer.run(sign))
// The old getSharedSecret clears the cache on every call. Model this narrowly
// with ECDH + encrypt, omitting the legacy dispatcher's public key derivation.
compare('nip44.encrypt (same peer)', () => encrypt(message, getConversationKey(sk, peer)),
  () => signer.run(dm))
signer.clear()
sk.fill(0)
