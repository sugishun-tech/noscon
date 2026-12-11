import { build } from 'esbuild'
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'

const read = p => readFileSync(p, 'utf8')
const manifest = JSON.parse(read('src/manifest.json'))
assert.equal(manifest.version, JSON.parse(read('package.json')).version)
assert.deepEqual(manifest.permissions, ['storage'])
assert.ok(manifest.content_security_policy.includes("connect-src 'none'"))
assert.ok(!manifest.protocol_handlers && !manifest.browser_specific_settings.gecko.update_url)
rmSync('dist', {recursive:true, force:true})
mkdirSync('dist')
for (const file of ['manifest.json', 'ui.html', 'ui.css', 'icon.png']) copyFileSync('src/'+file,'dist/'+file)
const stats = await build({
  entryPoints: ['src/bridge.js','src/background.js','src/ui.js'],
  outdir:'dist', bundle:true, format:'iife', target:'firefox140', platform:'browser',
  minify:true, legalComments:'none', metafile:true, logLevel:'info'
})
const licenses = ['noscon / nos2x-fox (fiatjaf, diegogurpegui and contributors)\n'+read('LICENSE')]
const deps = new Set()
for (const input of Object.keys(stats.metafile.inputs)) {
  const pkg = input.match(/^node_modules\/((?:@[^/]+\/)?[^/]+)\//)?.[1]
  if (pkg) deps.add(pkg)
}
for (const pkg of [...deps].sort()) {
  const dir = 'node_modules/'+pkg
  licenses.push(pkg+' '+JSON.parse(read(dir+'/package.json')).version+'\n'+read(dir+'/LICENSE'))
}
writeFileSync('dist/LICENSE.txt',licenses.join('\n\n'))
const files = readdirSync('dist').sort()
for (const file of files) {
  const path = 'dist/'+file
  if (/\.(js|css|html)$/.test(file)) {
    assert.doesNotMatch(read(path),/\b(?:fetch|XMLHttpRequest|WebSocket|WebTransport|EventSource|sendBeacon|RTCPeerConnection|eval|importScripts|onMessageExternal|onConnectExternal|console)\b|https?:\/\/[a-zA-Z0-9]|wss?:\/\//,file)
  }
  utimesSync(path, 1704067200, 1704067200)
}
rmSync('noscon.xpi',{force:true})
execFileSync('zip',['-X','-9','-q','../noscon.xpi',...files],{cwd:'dist',env:{...process.env,TZ:'UTC'}})
