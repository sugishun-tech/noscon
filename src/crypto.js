import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bech32 } from '@scure/base'
import * as nip04 from 'nostr-tools/nip04'
import * as nip44 from 'nostr-tools/nip44'

export const publicKey = secret => bytesToHex(schnorr.getPublicKey(secret))
export const generate = () => schnorr.utils.randomSecretKey()
export const encodeKey = (prefix, bytes) => bech32.encode(prefix,bech32.toWords(bytes))
export const npub = hex => encodeKey('npub',hexToBytes(hex))

export function parseSecret(value) {
  let bytes
  try {
    const str = value.trim()
    if (/^[0-9a-f]{64}$/i.test(str)) bytes = hexToBytes(str)
    else {
      const {prefix,words} = bech32.decode(str)
      if (prefix === 'nsec') bytes = bech32.fromWords(words)
    }
    if (bytes && bytes.length === 32 && secp256k1.utils.isValidSecretKey(bytes)) return bytes
  } catch {}
  bytes?.fill(0)
  throw new Error('秘密鍵の形式または値が不正')
}

const utf8 = new TextEncoder()

// The NIP-01 fields are validated on the way into the signer. Hash once,
// with the public key derived at unlock. noble also self-verifies the signature.
export class Signer {
  #peers = new Map()
  #key
  constructor(secret) {
    this.#key = secret.slice()
    this.pubkey = publicKey(this.#key)
  }
  clear() {
    this.#key?.fill(0)
    this.#key = null
    for (const key of this.#peers.values()) key.fill(0)
    this.#peers.clear()
  }
  run({method,arg,text}) {
    if (!this.#key) throw new Error('Locked')
    switch (method) {
      case 'getPublicKey': return this.pubkey
      case 'signEvent': {
        const {kind,created_at,tags,content,pubkey} = arg
        if (pubkey && pubkey !== this.pubkey) throw new Error('Wrong key')
        const body = JSON.stringify([0,this.pubkey,created_at,kind,tags,content])
        const hash = sha256(utf8.encode(body))
        const sig = bytesToHex(schnorr.sign(hash,this.#key))
        return {kind,created_at,tags,content,pubkey:this.pubkey,id:bytesToHex(hash),sig}
      }
      case 'nip04.encrypt': return nip04.encrypt(this.#key,arg,text)
      case 'nip04.decrypt': {
        const [c,iv,...extra] = text.split('?iv=')
        if (!c || iv?.length !== 24 || extra.length) throw new Error('Invalid ciphertext')
        return nip04.decrypt(this.#key,arg,text)
      }
      case 'nip44.encrypt': case 'nip44.decrypt': {
        let key = this.#peers.get(arg)
        if (!key) {
          key = nip44.getConversationKey(this.#key,arg)
          if (this.#peers.size === 64) {
            const oldest = this.#peers.keys().next().value
            this.#peers.get(oldest).fill(0)
            this.#peers.delete(oldest)
          }
        } else this.#peers.delete(arg)
        this.#peers.set(arg,key)
        return method === 'nip44.encrypt' ? nip44.encrypt(text,key) : nip44.decrypt(text,key)
      }
      default: throw new Error('Unsupported method')
    }
  }
}
