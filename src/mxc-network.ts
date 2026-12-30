import type { SandboxPolicy } from "@microsoft/mxc-sdk"
import type { EffectiveNetworkPolicy } from "./types.ts"

export type MxcNetworkPolicy = NonNullable<SandboxPolicy["network"]>

/**
 * Translate the effective network policy into MXC's directional network block.
 *
 * When the local filtering proxy is active it is the only intended exit, so
 * direct egress and host-loopback access stay denied and the proxy enforces
 * allow/block rules and `allowLocalNetwork`. Otherwise MXC directly enforces
 * `allowOutbound` for egress. MXC host-loopback access is always denied here:
 * Bubblewrap rejects `hostLoopback: 'allow'`, and loopback requests are
 * bridged by the local filtering proxy instead.
 */
export function buildMxcNetworkPolicy(network: EffectiveNetworkPolicy): MxcNetworkPolicy {
  return {
    egress: {
      default: network.useLocalProxy || network.allowOutbound === false ? "deny" : "allow",
    },
    ingress: { default: "deny", hostLoopback: "deny" },
  }
}
