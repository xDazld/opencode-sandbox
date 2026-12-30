import assert from "node:assert/strict"
import { test } from "bun:test"
import { buildMxcNetworkPolicy } from "../src/mxc-network.ts"
import type { EffectiveNetworkPolicy } from "../src/types.ts"

const baseNetwork: EffectiveNetworkPolicy = {
  allowOutbound: true,
  allowLocalNetwork: true,
  allowedHosts: [],
  blockedHosts: [],
  extraCaCertificates: [],
  useLocalProxy: true,
}

test("buildMxcNetworkPolicy denies direct egress when the local filtering proxy is active", () => {
  for (const allowOutbound of [true, false]) {
    for (const allowLocalNetwork of [true, false]) {
      assert.deepEqual(
        buildMxcNetworkPolicy({ ...baseNetwork, allowOutbound, allowLocalNetwork }),
        {
          egress: { default: "deny" },
          ingress: { default: "deny", hostLoopback: "deny" },
        },
      )
    }
  }
})

test("buildMxcNetworkPolicy maps allowOutbound to MXC egress without a local proxy and never requests MXC host loopback", () => {
  assert.deepEqual(buildMxcNetworkPolicy({ ...baseNetwork, useLocalProxy: false }), {
    egress: { default: "allow" },
    ingress: { default: "deny", hostLoopback: "deny" },
  })
  assert.deepEqual(buildMxcNetworkPolicy({ ...baseNetwork, useLocalProxy: false, allowOutbound: false }), {
    egress: { default: "deny" },
    ingress: { default: "deny", hostLoopback: "deny" },
  })
})
