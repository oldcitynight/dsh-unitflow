// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import { getCACertificates } from 'node:tls'
import { isIP } from 'node:net'
import { Agent, EnvHttpProxyAgent, fetch } from 'undici'

export function isLoopback(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (isIP(h) === 6) {
    const normalized = new URL('http://[' + h + ']').hostname
    return normalized === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:/.test(normalized)
  }
  return h === 'localhost' || h.endsWith('.localhost') || (isIP(h) === 4 && h.startsWith('127.'))
}
export function proxyOptions(env = process.env) {
  return { httpProxy: env.http_proxy ?? env.HTTP_PROXY ?? '', httpsProxy: env.https_proxy ?? env.HTTPS_PROXY ?? env.http_proxy ?? env.HTTP_PROXY ?? '',
    noProxy: env.no_proxy ?? env.NO_PROXY ?? '' }
}
function proxyBypassed(url, noProxy) {
  if (!noProxy) return false
  let hostname = url.hostname.toLowerCase().replace(/^\[(.+)\]$/, '$1')
  if (hostname.length > 1 && hostname.endsWith('.')) hostname = hostname.slice(0, -1)
  const port = Number.parseInt(url.port, 10) || (url.protocol === 'https:' ? 443 : url.protocol === 'http:' ? 80 : 0)
  for (const raw of noProxy.split(/[,\s]/)) {
    if (!raw) continue
    let host, entryPort = 0
    const v6 = raw.match(/^\[(.+)\]:(\d+)$/)
    if (v6) { host = v6[1]; entryPort = Number.parseInt(v6[2], 10) }
    else {
      const unbracketed = raw.replace(/^\[(.+)\]$/, '$1')
      const parsed = (unbracketed.match(/:/g) || []).length === 1 && unbracketed.match(/^(.+):(\d+)$/)
      host = parsed ? parsed[1] : unbracketed
      entryPort = parsed ? Number.parseInt(parsed[2], 10) : 0
    }
    if (entryPort && entryPort !== port) continue
    if (host === '*') return true
    const wildcard = raw.startsWith('*')
    const normalized = host.replace(/^\*?\./, '').replace(/^(.+)\.$/, '$1').toLowerCase()
    if (!wildcard && hostname === normalized) return true
    if (hostname.endsWith('.' + normalized)) return true
  }
  return false
}
// Node consumes NODE_EXTRA_CA_CERTS at startup. Apply an explicit OpenSSL CA
// file consistently to the origin, HTTPS proxy and tunneled TLS connections.
let key, agent
export function platformFetch(endpoint, options = {}) {
  if (options.dispatcher) return fetch(endpoint, options)
  const proxy = proxyOptions(), url = new URL(endpoint)
  const selectedProxy = url.protocol === 'https:' ? proxy.httpsProxy : url.protocol === 'http:' ? proxy.httpProxy : ''
  const proxied = !isLoopback(url.hostname) && Boolean(selectedProxy) && !proxyBypassed(url, proxy.noProxy)
  let proxyProtocol
  if (proxied) {
    try { proxyProtocol = new URL(selectedProxy).protocol } catch {}
  }
  const originTls = url.protocol === 'https:'
  const proxyTlsNeeded = proxied && proxyProtocol === 'https:'
  const file = (originTls || proxyTlsNeeded) ? (process.env.SSL_CERT_FILE || undefined) : undefined
  if (!proxied && !file) return fetch(endpoint, options)
  const stamp = file ? fs.statSync(file, { bigint: true }) : null
  const next = JSON.stringify([proxied && proxy, originTls, proxyTlsNeeded, file, String(stamp?.ino), String(stamp?.mtimeNs)])
  if (key !== next) {
    const previous = agent
    const tls = file ? { ca: [...getCACertificates('default'), fs.readFileSync(file, 'utf8')] } : {}
    agent = proxied ? new EnvHttpProxyAgent({ ...proxy, connect: tls, requestTls: tls, proxyTls: tls }) : new Agent({ connect: tls })
    key = next
    previous?.close().catch(() => {})
  }
  return fetch(endpoint, { ...options, dispatcher: agent })
}
