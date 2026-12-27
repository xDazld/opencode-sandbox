/**
 * Local filtering HTTP(S) proxy for MXC.
 *
 * MXC's Bubblewrap backend enforces outbound traffic with an L3/L4 policy and
 * supports a loopback HTTP(S) proxy endpoint. This proxy implements Copilot's
 * host-rule model on top of that endpoint:
 *   - allowedHosts / blockedHosts (hostnames, *.wildcards, IPs, CIDRs, *)
 *   - allowOutbound (internet + private networks)
 *   - allowLocalNetwork (host loopback)
 *   - optional upstream HTTP(S) proxy, with credentials
 *
 * HTTPS is tunnelled with CONNECT; request headers inside the tunnel are not
 * inspected or rewritten.
 */

import http from "node:http"
import https from "node:https"
import net from "node:net"
import tls from "node:tls"
import dns from "node:dns/promises"
import type { Duplex } from "node:stream"
import type { EffectiveNetworkPolicy, ProxyConfig } from "./types.ts"

export interface HostRule {
  type: "any" | "wildcard" | "ip" | "cidr" | "invalid" | "domain"
  raw: string
  suffix?: string
  address?: string
  host?: string
  prefix?: number
  blockList?: net.BlockList
}

export interface DestinationDecision {
  allowed: boolean
  reason?: string
  addresses: string[]
}

export interface UpstreamProxy {
  protocol: string
  hostname: string
  port: number
  username?: string
  password?: string
}

export interface SandboxProxy {
  url: string
  port: number
  server: http.Server
  close: () => void
}

type ResolveHost = (host: string) => Promise<string[]>

function stripBrackets(host: string): string {
  if (host.startsWith("[") && host.endsWith("]")) return host.slice(1, -1)
  return host
}

function normalizeHost(host: unknown): string {
  return stripBrackets(String(host || "").trim().toLowerCase()).replace(/\.$/, "")
}

function parseIPv6Groups(value: string): number[] | undefined {
  const raw = stripBrackets(value).split("%")[0]!
  if (net.isIP(raw) !== 6) return undefined
  let text = raw.toLowerCase()
  const v4Match = /(\d+\.\d+\.\d+\.\d+)$/.exec(text)
  if (v4Match) {
    const octets = v4Match[1]!.split(".").map(Number)
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return undefined
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16)
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16)
    text = text.slice(0, text.length - v4Match[1]!.length) + `${hi}:${lo}`
  }
  const doubleColon = text.indexOf("::")
  let parts: string[]
  if (doubleColon !== -1) {
    const left = text.slice(0, doubleColon)
    const right = text.slice(doubleColon + 2)
    const head = left ? left.split(":") : []
    const tail = right ? right.split(":") : []
    const missing = 8 - head.length - tail.length
    if (missing < 0) return undefined
    parts = [...head, ...Array<string>(missing).fill("0"), ...tail]
  } else {
    parts = text.split(":")
  }
  if (parts.length !== 8) return undefined
  const groups: number[] = []
  for (const part of parts) {
    if (part === "") return undefined
    const parsed = Number.parseInt(part, 16)
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0xffff) return undefined
    groups.push(parsed)
  }
  return groups
}

function isIPv4MappedGroups(groups: number[]): boolean {
  return (
    groups.length === 8 &&
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  )
}

function ipv4FromGroups(groups: number[]): string {
  const hi = groups[6]!
  const lo = groups[7]!
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`
}

function normalizeAddress(ip: unknown): string {
  let value = stripBrackets(String(ip || "").trim().toLowerCase())
  const zone = value.indexOf("%")
  if (zone !== -1) value = value.slice(0, zone)
  const groups = parseIPv6Groups(value)
  if (groups) {
    if (isIPv4MappedGroups(groups)) return ipv4FromGroups(groups)
    return groups.map((group) => group.toString(16)).join(":")
  }
  return value
}

export function parseHostRule(rule: string): HostRule {
  const value = normalizeHost(rule)
  if (value === "*") return { type: "any", raw: rule }
  if (value.startsWith("*.")) return { type: "wildcard", suffix: value.slice(2), raw: rule }
  if (net.isIP(value)) return { type: "ip", address: value, raw: rule }
  if (value.includes("/")) {
    const [address, prefixText] = value.split("/")
    const family = net.isIP(address ?? "")
    const prefix = Number(prefixText)
    if (!family || !Number.isInteger(prefix)) return { type: "invalid", raw: rule }
    if ((family === 4 && (prefix < 0 || prefix > 32)) || (family === 6 && (prefix < 0 || prefix > 128))) {
      return { type: "invalid", raw: rule }
    }
    const blockList = new net.BlockList()
    try {
      blockList.addSubnet(address!, prefix, family === 6 ? "ipv6" : "ipv4")
    } catch {
      return { type: "invalid", raw: rule }
    }
    return { type: "cidr", address, prefix, blockList, raw: rule }
  }
  return { type: "domain", host: value, raw: rule }
}

function matchesHostnamePattern(rule: HostRule, host: string, includeSubdomains: boolean): boolean {
  if (rule.type === "any") return true
  if (rule.type === "wildcard") return host.endsWith("." + rule.suffix)
  if (rule.type === "domain") {
    return host === rule.host || (includeSubdomains && host.endsWith("." + rule.host))
  }
  return false
}

function matchesAddressRule(rule: HostRule, address: string): boolean {
  const normalized = normalizeAddress(address)
  const family = net.isIP(normalized)
  if (!family) return false
  if (rule.type === "ip") return normalizeAddress(rule.address) === normalized
  if (rule.type === "cidr") {
    try {
      return rule.blockList!.check(normalized, family === 6 ? "ipv6" : "ipv4")
    } catch {
      return false
    }
  }
  return false
}

function isAddressRule(rule: HostRule): boolean {
  return rule.type === "ip" || rule.type === "cidr"
}

function isLoopbackAddress(address: string): boolean {
  const value = normalizeAddress(address)
  const family = net.isIP(value)
  if (family === 4) return value.startsWith("127.") || value === "0.0.0.0"
  if (family === 6) {
    const groups = parseIPv6Groups(value)
    if (!groups) return false
    if (!groups.slice(0, 7).every((group) => group === 0)) return false
    return groups[7] === 0 || groups[7] === 1
  }
  return false
}

function isPrivateAddress(address: string): boolean {
  const value = normalizeAddress(address)
  const family = net.isIP(value)
  if (family === 4) {
    const [a = 0, b = 0] = value.split(".").map(Number)
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 169 && b === 254) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 0) return true
    return false
  }
  if (family === 6) {
    const groups = parseIPv6Groups(value)
    if (!groups) return false
    const first = groups[0]!
    // fc00::/7 (unique local), fe80::/10 (link local), fec0::/10 (site local)
    if ((first & 0xfe00) === 0xfc00) return true
    if ((first & 0xffc0) === 0xfe80) return true
    if ((first & 0xffc0) === 0xfec0) return true
    return false
  }
  return false
}

function isLoopbackHost(host: string): boolean {
  const value = normalizeHost(host)
  if (value === "localhost" || value.endsWith(".localhost")) return true
  return net.isIP(value) ? isLoopbackAddress(value) : false
}

async function resolveHost(host: string): Promise<string[]> {
  const value = normalizeHost(host)
  if (net.isIP(value)) return [value]
  const results = await dns.lookup(value, { all: true, verbatim: true })
  return results.map((entry) => entry.address)
}

/**
 * Decide whether a destination is permitted by the network policy.
 */
export async function evaluateDestination(
  network: Pick<EffectiveNetworkPolicy, "allowedHosts" | "blockedHosts" | "allowOutbound" | "allowLocalNetwork">,
  host: string,
  { resolve = resolveHost }: { resolve?: ResolveHost } = {},
): Promise<DestinationDecision> {
  const normalizedHost = normalizeHost(host)
  const allowedRules = (network.allowedHosts ?? []).map(parseHostRule)
  const blockedRules = (network.blockedHosts ?? []).map(parseHostRule)
  const allowOutbound = network.allowOutbound !== false
  const allowLocalNetwork = network.allowLocalNetwork !== false

  // Hostname-based deny rules block before DNS resolution (works even when the
  // name does not resolve).
  for (const rule of blockedRules) {
    if (rule.type !== "ip" && rule.type !== "cidr" && matchesHostnamePattern(rule, normalizedHost, true)) {
      return { allowed: false, reason: `blocked by blockedHosts rule "${rule.raw}"`, addresses: [] }
    }
  }

  let addresses: string[] = []
  if (net.isIP(normalizedHost)) {
    addresses = [normalizedHost]
  } else {
    try {
      addresses = await resolve(normalizedHost)
    } catch (error) {
      return { allowed: false, reason: `could not resolve host ${normalizedHost}`, addresses: [] }
    }
    if (addresses.length === 0) {
      return { allowed: false, reason: `could not resolve host ${normalizedHost}`, addresses: [] }
    }
  }
  addresses = addresses.map(normalizeAddress)

  for (const rule of blockedRules) {
    if (rule.type === "ip" || rule.type === "cidr") {
      if (addresses.some((address) => matchesAddressRule(rule, address))) {
        return { allowed: false, reason: `blocked by blockedHosts rule "${rule.raw}"`, addresses }
      }
    }
  }

  const loopback = isLoopbackHost(normalizedHost) || addresses.some(isLoopbackAddress)
  const privateNetwork = !loopback && addresses.some(isPrivateAddress)

  if (loopback) {
    if (!allowLocalNetwork) {
      return { allowed: false, reason: "local network / loopback access is disabled (allowLocalNetwork: false)", addresses }
    }
  } else if (!allowOutbound) {
    return {
      allowed: false,
      reason: privateNetwork ? "private network access is disabled (allowOutbound: false)" : "outbound network access is disabled (allowOutbound: false)",
      addresses,
    }
  }

  if (allowedRules.length > 0) {
    const autoLocal = allowOutbound && allowLocalNetwork ? ["localhost", "127.0.0.1", "::1"] : []
    const effectiveRules = [...allowedRules, ...autoLocal.map((r) => parseHostRule(r))]
    let allowed = false
    if (net.isIP(normalizedHost)) {
      allowed = effectiveRules.some((rule) => {
        if (isAddressRule(rule)) return matchesAddressRule(rule, normalizedHost)
        return false
      })
    } else {
      const nameAllowed = effectiveRules.some((rule) => !isAddressRule(rule) && matchesHostnamePattern(rule, normalizedHost, false))
      const addressAllowRules = effectiveRules.filter(isAddressRule)
      const addressesAllowed =
        addressAllowRules.length > 0 && addresses.length > 0 &&
        addresses.every((address) => addressAllowRules.some((rule) => matchesAddressRule(rule, address)))
      allowed = nameAllowed || addressesAllowed
    }
    if (!allowed) {
      return { allowed: false, reason: `destination is not covered by allowedHosts`, addresses }
    }
  }

  return { allowed: true, addresses }
}

function makeUpstream(networkProxy?: ProxyConfig): UpstreamProxy | undefined {
  if (!networkProxy || !networkProxy.url) return undefined
  const parsed = new URL(networkProxy.url)
  return {
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    port: Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80)),
    username: networkProxy.username,
    password: networkProxy.password,
  }
}

function proxyAuthorizationHeader(upstream?: UpstreamProxy): string | undefined {
  if (!upstream || !upstream.username) return undefined
  const token = Buffer.from(`${upstream.username}:${upstream.password ?? ""}`).toString("base64")
  return `Basic ${token}`
}

function parseConnectTarget(authority: string): { host: string; port: number } {
  const value = authority.trim()
  if (value.startsWith("[")) {
    const end = value.indexOf("]")
    const host = value.slice(1, end)
    const port = Number(value.slice(end + 2)) || 443
    return { host, port }
  }
  const idx = value.lastIndexOf(":")
  if (idx === -1) return { host: value, port: 443 }
  return { host: value.slice(0, idx), port: Number(value.slice(idx + 1)) || 443 }
}

function createPinnedLookup(host: string, addresses: string[]) {
  return (
    _hostname: string,
    options: { all?: boolean } | ((...args: any[]) => void),
    callback?: (...args: any[]) => void,
  ) => {
    let cb = callback
    let opts: { all?: boolean } = options as { all?: boolean }
    if (typeof options === "function") {
      cb = options as (...args: any[]) => void
      opts = {}
    }
    if (!cb) return
    const entries = addresses.map((address) => ({
      address,
      family: net.isIP(address) as 4 | 6,
    }))
    if (opts?.all) {
      cb(null, entries)
    } else {
      const first = entries[0]
      if (!first) {
        cb(new Error(`no resolved address for ${host}`))
        return
      }
      cb(null, first.address, first.family)
    }
  }
}

function responseText(status: number, reason: string, message: string): string {
  return `HTTP/1.1 ${status} ${reason}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: ${Buffer.byteLength(message)}\r\n\r\n${message}`
}

function upstreamCaOption(caCertificates: string[]): { ca?: string[] } {
  if (!caCertificates || caCertificates.length === 0) return {}
  return { ca: [...tls.rootCertificates, ...caCertificates] }
}

function openUpstreamTunnel({
  upstream,
  host,
  port,
  caCertificates,
}: {
  upstream: UpstreamProxy
  host: string
  port: number
  caCertificates: string[]
}): Promise<net.Socket> {
  return new Promise<net.Socket>((resolve, reject) => {
    const requester = upstream.protocol === "https:" ? https.request : http.request
    const auth = proxyAuthorizationHeader(upstream)
    const request = requester({
      host: upstream.hostname,
      port: upstream.port,
      method: "CONNECT",
      path: `${host}:${port}`,
      headers: {
        Host: `${host}:${port}`,
        ...(auth ? { "Proxy-Authorization": auth } : {}),
      },
      ...(upstream.protocol === "https:" ? upstreamCaOption(caCertificates) : {}),
    })
    request.on("connect", (response, socket, head) => {
      if (response.statusCode !== 200) {
        socket.destroy()
        reject(new Error(`Upstream proxy returned ${response.statusCode}`))
        return
      }
      if (head?.length) socket.unshift(head)
      resolve(socket)
    })
    request.on("error", reject)
    request.end()
  })
}

/**
 * Start the local filtering proxy on 127.0.0.1:0.
 */
export async function startSandboxProxy({
  network,
  caCertificates = [],
  log = () => {},
}: {
  network: EffectiveNetworkPolicy
  caCertificates?: string[]
  log?: (message: string) => void
}): Promise<SandboxProxy> {
  const upstream = makeUpstream(network.proxy)
  // Copilot: the remote proxy applies only while Allow outbound connections is on.
  const activeUpstream = network.allowOutbound !== false ? upstream : undefined
  const sockets = new Set<Duplex>()
  let closed = false

  const handleConnect = (request: http.IncomingMessage, clientSocket: Duplex, head: Buffer) => {
    const { host, port } = parseConnectTarget(request.url || "")
    const fail = (status: number, reason: string, message: string) => {
      log(`sandbox proxy blocked connection to ${host}:${port}: ${message}`)
      if (!clientSocket.destroyed) clientSocket.end(responseText(status, reason, message + "\n"))
    }

    evaluateDestination(network, host)
      .then((decision) => {
        if (!decision.allowed) {
          fail(403, "Forbidden", `Sandbox proxy blocked connection to ${host}: ${decision.reason}`)
          return
        }
        if (closed) {
          fail(503, "Service Unavailable", "Sandbox proxy is shutting down")
          return
        }
        if (activeUpstream) {
          if (!clientSocket.destroyed) {
            openUpstreamTunnel({ upstream: activeUpstream, host, port, caCertificates })
              .then((upstreamSocket) => {
                if (clientSocket.destroyed) {
                  upstreamSocket.destroy()
                  return
                }
                clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
                if (head?.length) upstreamSocket.write(head)
                upstreamSocket.pipe(clientSocket)
                clientSocket.pipe(upstreamSocket)
                const destroyBoth = () => {
                  upstreamSocket.destroy()
                  clientSocket.destroy()
                }
                upstreamSocket.on("error", destroyBoth)
                clientSocket.on("error", destroyBoth)
              })
              .catch((error) => {
                const message = error instanceof Error ? error.message : String(error)
                fail(502, "Bad Gateway", `Upstream proxy error: ${message}`)
              })
          }
          return
        }

        const upstreamSocket = net.connect(
          {
            host,
            port,
            lookup: createPinnedLookup(host, decision.addresses) as any,
            autoSelectFamily: true,
          },
          () => {
            if (clientSocket.destroyed) {
              upstreamSocket.destroy()
              return
            }
            clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
            if (head?.length) upstreamSocket.write(head)
            upstreamSocket.pipe(clientSocket)
            clientSocket.pipe(upstreamSocket)
          },
        )
        const destroyBoth = () => {
          upstreamSocket.destroy()
          clientSocket.destroy()
        }
        upstreamSocket.on("error", (error) => {
          log(`sandbox proxy connection to ${host}:${port} failed: ${error.message}`)
          if (!clientSocket.destroyed) {
            clientSocket.write(responseText(502, "Bad Gateway", `Sandbox proxy could not connect to ${host}:${port}: ${error.message}\n`))
            clientSocket.destroy()
          }
          upstreamSocket.destroy()
        })
        clientSocket.on("error", destroyBoth)
      })
      .catch((error) => {
        const message = error instanceof Error ? error.message : String(error)
        fail(500, "Internal Server Error", `Sandbox proxy error: ${message}`)
      })
  }

  const server = http.createServer((request, response) => {
    let target
    try {
      target = new URL(request.url ?? "")
    } catch {
      const hostHeader = request.headers.host || ""
      target = new URL(`http://${hostHeader}${request.url ?? ""}`)
    }
    const host = target.hostname
    const port = Number(target.port || (target.protocol === "https:" ? 443 : 80))
    const deny = (status: number, message: string) => {
      log(`sandbox proxy blocked connection to ${host}:${port}: ${message}`)
      response.writeHead(status, { "content-type": "text/plain; charset=utf-8", connection: "close" })
      response.end(message + "\n")
    }

    evaluateDestination(network, host)
      .then((decision) => {
        if (!decision.allowed) {
          deny(403, `Sandbox proxy blocked connection to ${host}: ${decision.reason}`)
          return
        }
        const headers = { ...request.headers }
        delete headers["proxy-connection"]
        delete headers["proxy-authorization"]
        headers.host = target.host

        if (activeUpstream) {
          const headersUpstream = {
            ...headers,
            ...(proxyAuthorizationHeader(activeUpstream)
              ? { "Proxy-Authorization": proxyAuthorizationHeader(activeUpstream) }
              : {}),
          }
          const requestUpstream = activeUpstream.protocol === "https:" ? https.request : http.request
          const proxyRequest = requestUpstream(
            {
              host: activeUpstream.hostname,
              port: activeUpstream.port,
              method: request.method,
              path: target.href,
              headers: headersUpstream,
              ...(activeUpstream.protocol === "https:" ? upstreamCaOption(caCertificates) : {}),
            },
            (proxyResponse) => {
              response.writeHead(proxyResponse.statusCode || 502, proxyResponse.headers)
              proxyResponse.pipe(response)
            },
          )
          proxyRequest.on("error", (error) => deny(502, `Upstream proxy error: ${error.message}`))
          request.pipe(proxyRequest)
          return
        }

        const targetRequest = target.protocol === "https:" ? https.request : http.request
        // Resolve only through the addresses that passed evaluateDestination,
        // so a second DNS lookup (rebinding) cannot move the connection to a
        // blocked or loopback address.
        const proxyRequest = targetRequest(
          {
            host,
            port,
            lookup: createPinnedLookup(host, decision.addresses) as any,
            method: request.method,
            path: target.pathname + target.search,
            headers,
            ...(target.protocol === "https:" ? upstreamCaOption(caCertificates) : {}),
          },
          (proxyResponse) => {
            response.writeHead(proxyResponse.statusCode || 502, proxyResponse.headers)
            proxyResponse.pipe(response)
          },
        )
        proxyRequest.on("error", (error) => {
          deny(502, `Sandbox proxy could not connect to ${host}:${port}: ${error.message}`)
        })
        request.pipe(proxyRequest)
      })
      .catch((error) => {
        const message = error instanceof Error ? error.message : String(error)
        deny(500, `Sandbox proxy error: ${message}`)
      })
  })

  server.on("connect", (request, socket, head) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
    handleConnect(request, socket, head)
  })
  server.on("connection", (socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
  })

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => resolve())
  })
  const address = server.address()
  const port = typeof address === "object" && address ? address.port : 0

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    server,
    close() {
      if (closed) return
      closed = true
      for (const socket of sockets) {
        try {
          socket.destroy()
        } catch {
          // ignore
        }
      }
      try {
        server.close()
      } catch {
        // ignore
      }
    },
  }
}
