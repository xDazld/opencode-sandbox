import assert from "node:assert/strict"
import http from "node:http"
import net from "node:net"
import { afterEach, test } from "bun:test"
import { evaluateDestination, parseHostRule, startSandboxProxy } from "../src/proxy.ts"
import type { EffectiveNetworkPolicy } from "../src/types.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

const baseNetwork: EffectiveNetworkPolicy = {
  allowOutbound: true,
  allowLocalNetwork: true,
  allowedHosts: [],
  blockedHosts: [],
  extraCaCertificates: [],
  useLocalProxy: false,
}

test("evaluateDestination enforces allowOutbound / allowLocalNetwork", async () => {
  const resolvePublic = async () => ["93.184.216.34"]
  let result = await evaluateDestination(baseNetwork, "example.com", { resolve: resolvePublic })
  assert.equal(result.allowed, true)

  result = await evaluateDestination({ ...baseNetwork, allowOutbound: false }, "example.com", { resolve: resolvePublic })
  assert.equal(result.allowed, false)
  assert.match(result.reason ?? "", /outbound network access is disabled/)

  result = await evaluateDestination({ ...baseNetwork, allowLocalNetwork: false }, "localhost", {
    resolve: async () => ["127.0.0.1"],
  })
  assert.equal(result.allowed, false)
  assert.match(result.reason ?? "", /allowLocalNetwork/)

  result = await evaluateDestination({ ...baseNetwork, allowLocalNetwork: false, allowOutbound: false }, "127.0.0.1", {
    resolve: async () => ["127.0.0.1"],
  })
  assert.equal(result.allowed, false)

  result = await evaluateDestination({ ...baseNetwork, allowOutbound: false }, "localhost", {
    resolve: async () => ["127.0.0.1"],
  })
  assert.equal(result.allowed, true)

  result = await evaluateDestination(
    { ...baseNetwork, allowOutbound: true },
    "internal.example",
    { resolve: async () => ["10.1.2.3"] },
  )
  assert.equal(result.allowed, true)
  result = await evaluateDestination(
    { ...baseNetwork, allowOutbound: false },
    "internal.example",
    { resolve: async () => ["10.1.2.3"] },
  )
  assert.equal(result.allowed, false)
  assert.match(result.reason ?? "", /private network access is disabled/)
})

test("blockedHosts denies domains and subdomains before DNS resolution", async () => {
  let called = false
  const network = { ...baseNetwork, blockedHosts: ["evil.example.com"] }
  let result = await evaluateDestination(network, "evil.example.com", {
    resolve: async () => {
      called = true
      return ["93.184.216.34"]
    },
  })
  assert.equal(result.allowed, false)
  assert.equal(called, false)
  assert.match(result.reason ?? "", /blockedHosts rule "evil\.example\.com"/)

  result = await evaluateDestination(network, "sub.evil.example.com", { resolve: async () => ["93.184.216.34"] })
  assert.equal(result.allowed, false)

  result = await evaluateDestination({ ...baseNetwork, blockedHosts: ["10.0.0.0/8"] }, "internal.example", {
    resolve: async () => ["10.1.2.3"],
  })
  assert.equal(result.allowed, false)

  result = await evaluateDestination({ ...baseNetwork, blockedHosts: ["*"] }, "example.com", {
    resolve: async () => ["93.184.216.34"],
  })
  assert.equal(result.allowed, false)
})

test("allowedHosts supports exact names, strict wildcards, IPs and CIDRs and overrides defaults", async () => {
  const network = {
    ...baseNetwork,
    allowedHosts: ["example.com", "*.github.com", "10.0.0.0/8"],
  }
  const check = (host: string, addresses: string[]) => evaluateDestination(network, host, { resolve: async () => addresses })

  assert.equal((await check("example.com", ["93.184.216.34"])).allowed, true)
  assert.equal((await check("api.example.com", ["93.184.216.34"])).allowed, false)
  assert.equal((await check("api.github.com", ["140.82.112.5"])).allowed, true)
  assert.equal((await check("github.com", ["140.82.112.5"])).allowed, false)
  assert.equal((await check("internal.example", ["10.1.2.3"])).allowed, true)
  assert.equal((await check("other.example", ["192.168.1.1"])).allowed, false)
  // Localhost is auto-added to a non-empty allowlist while outbound + local are on.
  assert.equal((await check("localhost", ["127.0.0.1"])).allowed, true)

  const deniedWins = await evaluateDestination(
    { ...network, blockedHosts: ["example.com"] },
    "example.com",
    { resolve: async () => ["93.184.216.34"] },
  )
  assert.equal(deniedWins.allowed, false)

  const noAutoLocal = await evaluateDestination(
    { ...network, allowLocalNetwork: false },
    "localhost",
    { resolve: async () => ["127.0.0.1"] },
  )
  assert.equal(noAutoLocal.allowed, false)
})

test("evaluateDestination recognizes IPv4-mapped IPv6 forms for loopback and block rules", async () => {
  for (const host of ["::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:7f00:1"]) {
    const loopback = await evaluateDestination({ ...baseNetwork, allowLocalNetwork: false }, host)
    assert.equal(loopback.allowed, false, host)
    assert.match(loopback.reason ?? "", /allowLocalNetwork/)
  }
  const blocked = await evaluateDestination(
    { ...baseNetwork, blockedHosts: ["127.0.0.1"] },
    "::ffff:7f00:1",
  )
  assert.equal(blocked.allowed, false)
  assert.match(blocked.reason ?? "", /blockedHosts/)
  const privateBlocked = await evaluateDestination(
    { ...baseNetwork, blockedHosts: ["10.0.0.0/8"] },
    "::ffff:a00:1",
  )
  assert.equal(privateBlocked.allowed, false)
  assert.match(privateBlocked.reason ?? "", /blockedHosts/)
})

test("parseHostRule parses hostnames, wildcards, IPs and CIDRs", () => {
  assert.deepEqual(parseHostRule("example.com"), { type: "domain", host: "example.com", raw: "example.com" })
  assert.equal(parseHostRule("*.example.com").type, "wildcard")
  assert.equal(parseHostRule("127.0.0.1").type, "ip")
  assert.equal(parseHostRule("10.0.0.0/8").type, "cidr")
  assert.equal(parseHostRule("fd00::/8").type, "cidr")
  assert.equal(parseHostRule("*").type, "any")
  assert.equal(parseHostRule("not/a/cidr").type, "invalid")
})

function startTarget(handler: http.RequestListener): Promise<{ server: http.Server; port: number }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler)
    server.listen(0, "127.0.0.1", () => {
      cleanups.push(() => {
        server.close()
      })
      const address = server.address()
      resolve({ server, port: typeof address === "object" && address ? address.port : 0 })
    })
  })
}

function proxyHttpRequest({
  proxy,
  url,
  headers = {},
}: {
  proxy: { port: number }
  url: string
  headers?: Record<string, string>
}): Promise<{ status: number | undefined; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: proxy.port,
        method: "GET",
        path: url,
        headers: { Host: new URL(url).host, ...headers },
      },
      (res) => {
        let body = ""
        res.setEncoding("utf8")
        res.on("data", (chunk) => (body += chunk))
        res.on("end", () => resolve({ status: res.statusCode, body }))
      },
    )
    req.on("error", reject)
    req.end()
  })
}

test("sandbox proxy forwards allowed HTTP requests and blocks others", async () => {
  const target = await startTarget((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" })
    res.end(`TARGET-OK:${req.url}`)
  })
  const proxy = await startSandboxProxy({
    network: { ...baseNetwork, allowedHosts: ["127.0.0.1"] },
  })
  cleanups.push(() => proxy.close())

  const ok = await proxyHttpRequest({ proxy, url: `http://127.0.0.1:${target.port}/hello` })
  assert.equal(ok.status, 200)
  assert.equal(ok.body, "TARGET-OK:/hello")

  const blockedProxy = await startSandboxProxy({
    network: { ...baseNetwork, allowedHosts: ["example.com"] },
  })
  cleanups.push(() => blockedProxy.close())
  // 127.0.0.2 is loopback but not one of the auto-added localhost entries.
  const blocked = await proxyHttpRequest({ proxy: blockedProxy, url: `http://127.0.0.2:${target.port}/hello` })
  assert.equal(blocked.status, 403)
  assert.match(blocked.body, /Sandbox proxy blocked connection/)

  const deniedProxy = await startSandboxProxy({
    network: { ...baseNetwork, blockedHosts: ["127.0.0.1"] },
  })
  cleanups.push(() => deniedProxy.close())
  const denied = await proxyHttpRequest({ proxy: deniedProxy, url: `http://127.0.0.1:${target.port}/hello` })
  assert.equal(denied.status, 403)
  assert.match(denied.body, /blockedHosts/)
})

test("sandbox proxy chains HTTP requests through an upstream proxy with credentials", async () => {
  const received: Array<{ url?: string; authorization?: string }> = []
  const upstream = http.createServer((req, res) => {
    received.push({ url: req.url, authorization: req.headers["proxy-authorization"] })
    res.writeHead(200, { "content-type": "text/plain" })
    res.end("UPSTREAM-OK")
  })
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()))
  cleanups.push(() => {
    upstream.close()
  })
  const upstreamAddress = upstream.address()
  const upstreamPort = typeof upstreamAddress === "object" && upstreamAddress ? upstreamAddress.port : 0

  const proxy = await startSandboxProxy({
    network: {
      ...baseNetwork,
      proxy: { url: `http://127.0.0.1:${upstreamPort}`, username: "u", password: "p" },
    },
  })
  cleanups.push(() => proxy.close())

  const response = await proxyHttpRequest({ proxy, url: "http://127.0.0.1:12345/abc?x=1" })
  assert.equal(response.status, 200)
  assert.equal(response.body, "UPSTREAM-OK")
  assert.equal(received.length, 1)
  assert.equal(received[0].url, "http://127.0.0.1:12345/abc?x=1")
  assert.equal(received[0].authorization, `Basic ${Buffer.from("u:p").toString("base64")}`)

  // Copilot: the remote proxy stays inactive while outbound connections are off.
  const target = await startTarget((req, res) => {
    res.writeHead(200)
    res.end("DIRECT-TARGET")
  })
  const outboundOff = await startSandboxProxy({
    network: {
      ...baseNetwork,
      allowOutbound: false,
      proxy: { url: `http://127.0.0.1:${upstreamPort}`, username: "u", password: "p" },
    },
  })
  cleanups.push(() => outboundOff.close())
  const direct = await proxyHttpRequest({ proxy: outboundOff, url: `http://127.0.0.1:${target.port}/direct` })
  assert.equal(direct.status, 200)
  assert.equal(direct.body, "DIRECT-TARGET")
  assert.equal(received.length, 1)
})

test("sandbox proxy tunnels allowed CONNECT requests and rejects denied ones", async () => {
  const targetServer = net.createServer((socket) => {
    socket.on("data", () => {
      socket.write("TUNNEL-OK")
      socket.end()
    })
  })
  await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", () => resolve()))
  cleanups.push(() => {
    targetServer.close()
  })
  const targetAddress = targetServer.address()
  const targetPort = typeof targetAddress === "object" && targetAddress ? targetAddress.port : 0

  const proxy = await startSandboxProxy({
    network: { ...baseNetwork, allowedHosts: ["127.0.0.1"] },
  })
  cleanups.push(() => proxy.close())

  const response = await new Promise<string>((resolve, reject) => {
    const socket = net.connect(proxy.port, "127.0.0.1", () => {
      socket.write(`CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`)
    })
    let data = ""
    let sent = false
    socket.on("data", (chunk) => {
      data += chunk.toString()
      if (!sent && data.includes("200 Connection Established")) {
        sent = true
        socket.write("ping")
      }
    })
    socket.on("end", () => resolve(data))
    socket.on("close", () => resolve(data))
    socket.on("error", reject)
  })
  assert.match(response, /200 Connection Established/)
  assert.match(response, /TUNNEL-OK/)

  const blockedProxy = await startSandboxProxy({
    network: { ...baseNetwork, blockedHosts: ["127.0.0.1"] },
  })
  cleanups.push(() => blockedProxy.close())
  const blocked = await new Promise<string>((resolve, reject) => {
    const socket = net.connect(blockedProxy.port, "127.0.0.1", () => {
      socket.write(`CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`)
    })
    let data = ""
    socket.on("data", (chunk) => (data += chunk.toString()))
    socket.on("close", () => resolve(data))
    socket.on("error", reject)
  })
  assert.match(blocked, /403 Forbidden/)
})
