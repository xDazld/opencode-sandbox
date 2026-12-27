import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import { prepareExtraCaCertificates } from "../src/ca.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-ca-"))
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test("prepareExtraCaCertificates returns undefined without extra certificates", () => {
  assert.equal(prepareExtraCaCertificates({ extraCaCertificates: [] }), undefined)
  assert.equal(prepareExtraCaCertificates({}), undefined)
})

test("prepareExtraCaCertificates rejects relative, missing, non-certificate and private-key files", () => {
  const dir = tempDir()
  assert.throws(() => prepareExtraCaCertificates({ extraCaCertificates: ["relative.pem"] }), /must be absolute/)
  assert.throws(
    () => prepareExtraCaCertificates({ extraCaCertificates: [path.join(dir, "missing.pem")] }),
    /could not read CA file/,
  )
  const notCert = path.join(dir, "not-cert.pem")
  fs.writeFileSync(notCert, "hello\n")
  assert.throws(() => prepareExtraCaCertificates({ extraCaCertificates: [notCert] }), /does not contain a PEM certificate/)
  const privateKey = path.join(dir, "private.pem")
  fs.writeFileSync(privateKey, "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")
  assert.throws(() => prepareExtraCaCertificates({ extraCaCertificates: [privateKey] }), /contains a private key/)
})

test("prepareExtraCaCertificates creates a trust bundle and env vars for a valid CA", () => {
  let opensslAvailable = true
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" })
  } catch {
    opensslAvailable = false
  }
  if (!opensslAvailable) {
    return
  }
  const dir = tempDir()
  const key = path.join(dir, "ca.key")
  const cert = path.join(dir, "ca.pem")
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      key,
      "-out",
      cert,
      "-days",
      "1",
      "-subj",
      "/CN=opencode-sandbox-test-ca",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
    ],
    { stdio: "ignore" },
  )

  const bundle = prepareExtraCaCertificates({ extraCaCertificates: [cert] })
  assert.ok(bundle)
  cleanups.push(() => bundle.cleanup())
  assert.equal(fs.existsSync(bundle.path), true)
  assert.match(fs.readFileSync(bundle.path, "utf8"), /-----BEGIN CERTIFICATE-----/)
  assert.equal(bundle.certificates.length, 1)
  for (const key of ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"]) {
    assert.equal(bundle.env[key], bundle.path)
  }
  bundle.cleanup()
  assert.equal(fs.existsSync(bundle.path), false)
})
