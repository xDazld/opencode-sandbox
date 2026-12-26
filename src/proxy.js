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

function stripBrackets(host) {
  if (host.startsWith("[") && host.endsWith("]")) return host.slice(1, -1)
  return host
}

function normalizeHost(host) {
  return stripBrackets(String(host || "").trim().toLowerCase()).replace(/\.$/, "")
}

function normalizeAddress(ip) {
  const value = stripBrackets(String(ip || "").trim().toLowerCase())
  if (value.startsWith("::ffff:")) {
    const rest = value.slice("::ffff:".length)
    if (net.isIP(rest) === 4) return rest
  }
  return value
}

export function parseHostRule(rule) {
  const value = normalizeHost(rule)
  if (value === "*") return { type: "any", raw: rule }
  if (value.startsWith("*.")) return { type: "wildcard", suffix: value.slice(2), raw: rule }
  if (net.isIP(value)) return { type: "ip", address: value, raw: rule }
  if (value.includes("/")) {
    const [address, prefixText] = value.split("/")
    const family = net.isIP(address)
    const prefix = Number(prefixText)
    if (!family || !Number.isInteger(prefix)) return { type: "invalid", raw: rule }
    if ((family === 4 && (prefix < 0 || prefix > 32)) || (family === 6 && (prefix < 0 || prefix > 128))) {
      return { type: "invalid", raw: rule }
    }
    const blockList = new net.BlockList()
    try {
      blockList.addSubnet(address, prefix, family === 6 ? "ipv6" : "ipv4")
    } catch {
      return { type: "invalid", raw: rule }
    }
    return { type: "cidr", address, prefix, blockList, raw: rule }
  }
  return { type: "domain", host: value, raw: rule }
}

function matchesHostnamePattern(rule, host, includeSubdomains) {
  if (rule.type === "any") return true
  if (rule.type === "wildcard") return host.endsWith("." + rule.suffix)
  if (rule.type === "domain") {
    return host === rule.host || (includeSubdomains && host.endsWith("." + rule.host))
  }
  return false
}

function matchesAddressRule(rule, address) {
  const normalized = normalizeAddress(address)
  const family = net.isIP(normalized)
  if (!family) return false
  if (rule.type === "ip") return normalizeAddress(rule.address) === normalized
  if (rule.type === "cidr") {
    try {
      return rule.blockList.check(normalized, family === 6 ? "ipv6" : "ipv4")
    } catch {
      return false
    }
  }
  return false
}

function isAddressRule(rule) {
  return rule.type === "ip" || rule.type === "cidr"
}

function isLoopbackAddress(address) {
  const value = normalizeAddress(address)
  const family = net.isIP(value)
  if (family === 4) return value.startsWith("127.") || value === "0.0.0.0"
  if (family === 6) {
    return value === "::1" || value === "0:0:0:0:0:0:0:1" || value === "::"
  }
  return false
}

function isPrivateAddress(address) {
  const value = normalizeAddress(address)
  const family = net.isIP(value)
  if (family === 4) {
    const [a, b] = value.split(".").map(Number)
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 169 && b === 254) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 0) return true
    return false
  }
  if (family === 6) {
    return value.startsWith("fc") || value.startsWith("fd") || value.startsWith("fe8") || value.startsWith("fe9") ||
      value.startsWith("fea") || value.startsWith("feb")
  }
  return false
}

function isLoopbackHost(host) {
  const value = normalizeHost(host)
  if (value === "localhost" || value.endsWith(".localhost")) return true
  return net.isIP(value) ? isLoopbackAddress(value) : false
}

async function resolveHost(host) {
  const value = normalizeHost(host)
  if (net.isIP(value)) return [value]
  const results = await dns.lookup(value, { all: true, verbatim: true })
  return results.map((entry) => entry.address)
}

/**
 * Decide whether a destination is permitted by the network policy.
 *
 * @returns {Promise<{ allowed: boolean, reason?: string, addresses: string[] }>}
 */
export async function evaluateDestination(network, host, { resolve = resolveHost } = {}) {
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

  let addresses = []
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

function makeUpstream(networkProxy) {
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

function proxyAuthorizationHeader(upstream) {
  if (!upstream || !upstream.username) return undefined
  const token = Buffer.from(`${upstream.username}:${upstream.password ?? ""}`).toString("base64")
  return `Basic ${token}`
}

function parseConnectTarget(authority) {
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

function responseText(status, reason, message) {
  return `HTTP/1.1 ${status} ${reason}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: ${Buffer.byteLength(message)}\r\n\r\n${message}`
}

function upstreamCaOption(caCertificates) {
  if (!caCertificates || caCertificates.length === 0) return {}
  return { ca: [...tls.rootCertificates, ...caCertificates] }
}

function openUpstreamTunnel({ upstream, host, port, caCertificates }) {
  return new Promise((resolve, reject) => {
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
 *
 * @param {object} params
 * @param {object} params.network
 * @param {string[]} [params.caCertificates] extra upstream CA PEM strings
 * @param {(message: string) => void} [params.log]
 */
export async function startSandboxProxy({ network, caCertificates = [], log = () => {} }) {
  const upstream = makeUpstream(network.proxy)
  // Copilot: the remote proxy applies only while Allow outbound connections is on.
  const activeUpstream = network.allowOutbound !== false ? upstream : undefined
  const sockets = new Set()
  let closed = false

  const handleConnect = (request, clientSocket, head) => {
    const { host, port } = parseConnectTarget(request.url || "")
    const fail = (status, reason, message) => {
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
                fail(502, "Bad Gateway", `Upstream proxy error: ${error.message}`)
              })
          }
          return
        }

        const targetHost = decision.addresses[0] || host
        const upstreamSocket = net.connect({ host: targetHost, port }, () => {
          if (clientSocket.destroyed) {
            upstreamSocket.destroy()
            return
          }
          clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
          if (head?.length) upstreamSocket.write(head)
          upstreamSocket.pipe(clientSocket)
          clientSocket.pipe(upstreamSocket)
        })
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
        fail(500, "Internal Server Error", `Sandbox proxy error: ${error.message}`)
      })
  }

  const server = http.createServer((request, response) => {
    let target
    try {
      target = new URL(request.url)
    } catch {
      const hostHeader = request.headers.host || ""
      target = new URL(`http://${hostHeader}${request.url}`)
    }
    const host = target.hostname
    const port = Number(target.port || (target.protocol === "https:" ? 443 : 80))
    const deny = (status, message) => {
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
        const proxyRequest = targetRequest(
          {
            host,
            port,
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
      .catch((error) => deny(500, `Sandbox proxy error: ${error.message}`))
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

  await new Promise((resolve, reject) => {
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
