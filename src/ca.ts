/**
 * Extra CA certificate handling, matching Copilot's
 * `sandbox.userPolicy.network.extraCaCertificates` behavior:
 *   - each entry must be an absolute path to a readable PEM file
 *   - must contain CA certificates and no private key
 *   - sandboxed commands receive the trust bundle through the standard env
 *     vars: NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE,
 *     CURL_CA_BUNDLE and GIT_SSL_CAINFO
 */

import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const SYSTEM_CA_BUNDLES = [
  "/etc/ssl/certs/ca-certificates.crt",
  "/etc/pki/tls/certs/ca-bundle.crt",
  "/etc/ssl/cert.pem",
  "/etc/ssl/certs/ca-bundle.crt",
  "/etc/ssl/ca-bundle.pem",
]

function readSystemCaBundle(): string {
  for (const candidate of SYSTEM_CA_BUNDLES) {
    try {
      const text = fs.readFileSync(candidate, "utf8")
      if (text.includes("-----BEGIN CERTIFICATE-----")) return text
    } catch {
      // try next
    }
  }
  return ""
}

function validateCertificatePem(contents: string, file: string): string {
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(contents)) {
    throw new Error(`opencode-sandbox: CA file ${file} contains a private key; provide only public CA certificates`)
  }
  const blocks = contents.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []
  if (blocks.length === 0) {
    throw new Error(`opencode-sandbox: CA file ${file} does not contain a PEM certificate`)
  }
  for (const block of blocks) {
    let cert: crypto.X509Certificate
    try {
      cert = new crypto.X509Certificate(block)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      throw new Error(`opencode-sandbox: CA file ${file} has an invalid certificate: ${message}`)
    }
    if (!cert.ca) {
      throw new Error(`opencode-sandbox: certificate in ${file} is not a CA certificate (CA:TRUE is required)`)
    }
  }
  return blocks.join("\n") + "\n"
}

export interface ExtraCaBundle {
  path: string
  certificates: string[]
  env: Record<string, string>
  cleanup: () => void
}

/**
 * @param options.extraCaCertificates absolute paths to user-provided CA PEM files
 */
export function prepareExtraCaCertificates({
  extraCaCertificates = [],
}: { extraCaCertificates?: string[] } = {}): ExtraCaBundle | undefined {
  if (!Array.isArray(extraCaCertificates) || extraCaCertificates.length === 0) return undefined

  const extras: string[] = []
  for (const entry of extraCaCertificates) {
    if (typeof entry !== "string" || !path.isAbsolute(entry)) {
      throw new Error(`opencode-sandbox: extra CA certificate path must be absolute: ${String(entry)}`)
    }
    let contents: string
    try {
      contents = fs.readFileSync(entry, "utf8")
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      throw new Error(`opencode-sandbox: could not read CA file ${entry}: ${message}`)
    }
    extras.push(validateCertificatePem(contents, entry))
  }

  const bundle = readSystemCaBundle() + extras.join("")
  const file = path.join(os.tmpdir(), `opencode-sandbox-ca-${process.pid}-${crypto.randomBytes(6).toString("hex")}.pem`)
  const fd = fs.openSync(file, "wx", 0o600)
  try {
    fs.writeFileSync(fd, bundle)
  } finally {
    fs.closeSync(fd)
  }
  const cleanup = () => {
    try {
      fs.unlinkSync(file)
    } catch {
      // ignore
    }
  }
  return {
    path: file,
    certificates: extras,
    env: {
      NODE_EXTRA_CA_CERTS: file,
      SSL_CERT_FILE: file,
      REQUESTS_CA_BUNDLE: file,
      CURL_CA_BUNDLE: file,
      GIT_SSL_CAINFO: file,
    },
    cleanup,
  }
}
