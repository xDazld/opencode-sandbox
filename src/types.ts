export type PlatformName = "windows" | "linux" | "macos"

export interface FilesystemPathLists {
  readwritePaths: string[]
  readonlyPaths: string[]
  deniedPaths: string[]
  enumeratePaths: string[]
}

export interface FilesystemPlatforms {
  windows: FilesystemPathLists
  linux: FilesystemPathLists
  macos: FilesystemPathLists
}

export interface FilesystemPolicyConfig extends FilesystemPathLists {
  platforms: FilesystemPlatforms
}

export interface ProxyConfig {
  url: string
  username?: string
  password?: string
}

export interface NetworkPolicyConfig {
  allowOutbound: boolean
  allowLocalNetwork: boolean
  allowedHosts: string[]
  blockedHosts: string[]
  proxy?: ProxyConfig
  extraCaCertificates: string[]
}

export interface SeatbeltPolicyConfig {
  keychainAccess: boolean
  extraMachLookups: string[]
  extraMachRegisters: string[]
}

export interface UserPolicyConfig {
  filesystem: FilesystemPolicyConfig
  network: NetworkPolicyConfig
  seatbelt: SeatbeltPolicyConfig
  capabilities: string[]
}

export interface SandboxAuthConfig {
  git: boolean
  gh: boolean
}

export interface CredentialEntryConfig {
  injectHosts: string[]
}

export interface CredentialsConfig {
  envVars: Record<string, CredentialEntryConfig>
}

export interface SandboxConfig {
  enabled: boolean
  addCurrentWorkingDirectory: boolean
  sandboxMcpServers: boolean
  computerUseBypass: boolean
  sandboxLspServers: boolean
  sandboxExtensions: boolean
  allowBypass: boolean
  allowDevToolAccess: boolean
  allowTempStorage: boolean
  auth: SandboxAuthConfig
  credentials: CredentialsConfig
  env: Record<string, string>
  secretEnvVars: string[]
  containment: "process" | "bubblewrap" | "seatbelt" | "processcontainer"
  userPolicy: UserPolicyConfig
}

export interface EffectiveFilesystemPolicy {
  readwritePaths: string[]
  readonlyPaths: string[]
  deniedPaths: string[]
}

export interface EffectiveNetworkPolicy {
  allowOutbound: boolean
  allowLocalNetwork: boolean
  allowedHosts: string[]
  blockedHosts: string[]
  proxy?: ProxyConfig
  extraCaCertificates: string[]
  useLocalProxy: boolean
}

export interface EffectivePolicy {
  version: string
  platform: PlatformName
  cwd: string
  workspace: string
  containment: SandboxConfig["containment"]
  filesystem: EffectiveFilesystemPolicy
  network: EffectiveNetworkPolicy
  sections: Record<string, unknown>
  notes: string[]
  unsupported: Record<string, string>
  env: Record<string, string>
  secretEnvVars: string[]
  auth: SandboxAuthConfig
  credentials: CredentialsConfig
  effective: {
    readwritePaths: string[]
    readonlyPaths: string[]
    deniedPaths: string[]
    network: EffectiveNetworkPolicy
  }
}
