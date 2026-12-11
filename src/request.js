// The same structural limits apply before IPC and in the privileged receiver.
// Copy only NIP-01 inputs. Never forward foreign objects, untrusted methods,
// extra event properties, or caller-provided origin / permission fields.
const hex = /^[a-f0-9]{64}$/
const max = 1 << 20
function check(ok) { if (!ok) throw new Error('Invalid Nostr request') }

export function eventInput(e) {
  check(e && typeof e === 'object' && !Array.isArray(e))
  const {kind, created_at, content, tags, pubkey} = e
  check(Number.isInteger(kind) && kind >= 0 && kind <= 65535)
  check(Number.isSafeInteger(created_at) && created_at >= 0)
  check(typeof content === 'string' && content.length <= max)
  check(pubkey == null || pubkey === '' || (typeof pubkey === 'string' && hex.test(pubkey)))
  check(Array.isArray(tags))
  const n = tags.length
  check(Number.isInteger(n) && n >= 0 && n <= 8192)
  let chars = content.length, cells = 0
  const copy = []
  for (let i = 0; i < n; i++) {
    const row = tags[i]
    check(Array.isArray(row))
    const size = row.length
    check(Number.isInteger(size) && size > 0 && (cells += size) <= 32768)
    const tag = []
    for (let j = 0; j < size; j++) {
      const s = row[j]
      check(typeof s === 'string' && (chars += s.length) <= max)
      tag.push(s)
    }
    copy.push(tag)
  }
  return {kind, created_at, tags:copy, content, pubkey:pubkey || ''}
}

export function request(method, arg, text) {
  switch (method) {
    case 'getPublicKey': return {method}
    case 'signEvent': return {method, arg:eventInput(arg)}
    case 'nip04.encrypt': case 'nip04.decrypt':
    case 'nip44.encrypt': case 'nip44.decrypt':
      check(typeof arg === 'string' && hex.test(arg))
      check(typeof text === 'string' && text.length <= (method.endsWith('.encrypt') ? 131072 : 600000))
      if (method === 'nip44.encrypt') check(text.length > 0)
      return {method, arg, text}
    default: throw new Error('Unsupported Nostr method')
  }
}
