export type ProxyProtocol =
  | "vless"
  | "shadowsocks"
  | "trojan"
  | "hysteria2"
  | "socks"
  | "http";

export type OutboundMode = "physical_bypass" | "upstream_detour" | "default_route";

export type KillSwitchMode = "fail_closed" | "monitor_only";

export type AppProxyMode =
  | "netguard"
  | "external_managed"
  | "system_proxy"
  | "direct"
  | "custom_proxy";

export interface ManagedAppConfig {
  id: string;
  name: string;
  builtin: boolean;
  exePath?: string | null;
  processNames: string[];
  proxyMode: AppProxyMode;
  customProxyUrl?: string | null;
  wfpLock: boolean;
  extraArgs: string[];
}

export interface NodeProfile {
  id: string;
  name: string;
  protocol: ProxyProtocol;
  server: string;
  port: number;
  uuid?: string;
  flow?: string;
  security?: "none" | "tls" | "reality";
  sni?: string;
  fingerprint?: string;
  publicKey?: string;
  shortId?: string;
  method?: string;
  password?: string;
  username?: string;
  obfs?: string;
  obfsPassword?: string;
  allowInsecure?: boolean;
  certificateSha256?: string;
  expectedIp?: string;
  expectedCountry?: string;
  timezone?: string;
  locale?: string;
  outboundMode?: OutboundMode | null;
}

export type BrowserFingerprintMode = "clean_align" | "isolated_fingerprint";

export type BrowserGeolocationMode = "auto_follow_node" | "block" | "manual";

export type BrowserUiLanguageMode = "follow_locale" | "force_zh_cn";

export interface BrowserFingerprintConfig {
  timezone?: string | null;
  locale?: string | null;
  uiLanguageMode?: BrowserUiLanguageMode;
  screenWidth: number;
  screenHeight: number;
  devicePixelRatio: number;
  hardwareConcurrency: number;
  deviceMemory: number;
  webglVendor: string;
  webglRenderer: string;
  userAgent?: string | null;
  noiseSeed: string;
  geolocationMode?: BrowserGeolocationMode;
  latitude?: number | null;
  longitude?: number | null;
}

export interface BrowserProfile {
  id: string;
  name: string;
  builtin?: boolean;
  nodeId?: string | null;
  customProxyUrl?: string | null;
  homepage: string;
  fingerprintMode: BrowserFingerprintMode;
  fingerprint: BrowserFingerprintConfig;
  notes?: string | null;
}

export interface BrowserCookieRecord {
  name: string;
  value: string;
  domain: string;
  path: string;
  expires?: number | null;
  httpOnly: boolean;
  secure: boolean;
  sameSite?: string | null;
  hostOnly: boolean;
  session: boolean;
}

export interface CookieDeleteTarget {
  name: string;
  domain: string;
  path: string;
  secure?: boolean;
}

export interface ProfileCookiesSnapshot {
  profileId: string;
  liveMode: boolean;
  cookies: BrowserCookieRecord[];
  exportJson: string;
}

export interface CookieImportOutcome {
  importedCount: number;
  skippedCount: number;
  liveMode: boolean;
  totalCount: number;
  cookies: BrowserCookieRecord[];
  exportJson: string;
  warning?: string | null;
}

export interface UpstreamProxyConfig {
  enabled: boolean;
  protocol: "socks" | "http";
  server: string;
  port: number;
}

export type UrlRouterMode = "intercept_list" | "allow_edge_list" | "always_ask";

export interface UrlRouterConfig {
  mode: UrlRouterMode;
  interceptLoopbackOauth: boolean;
  fallbackBrowserPath?: string | null;
  interceptDomains: string[];
  edgeBypassDomains: string[];
}

export interface UrlRouterStatus {
  registered: boolean;
  registeredExeMatches: boolean;
  isDefaultHttp: boolean;
  isDefaultHttps: boolean;
  currentHttpProgId?: string | null;
  currentHttpsProgId?: string | null;
  fallbackBrowserPath?: string | null;
  currentExePath: string;
}

export interface PendingUrlPick {
  id: string;
  url: string;
  displayUrl: string;
  host: string;
  reason: string;
  createdAt: string;
}

export interface PendingUrlPickPayload {
  pick: PendingUrlPick;
  remainingCount: number;
}

export interface UrlRouteEvent {
  time: string;
  host: string;
  displayUrl: string;
  action: string;
  target: string;
}

export interface AppConfig {
  activeNodeId: string;
  nodes: NodeProfile[];
  outboundMode: OutboundMode;
  physicalInterfaceName?: string;
  upstreamProxy: UpstreamProxyConfig;
  killSwitch: KillSwitchMode;
  browserPort: number;
  cliPort: number;
  customBrowserPath?: string;
  claudeDesktopPath?: string;
  extraNoProxy: string;
  alignFingerprint: boolean;
  wfpLockEnabled: boolean;
  strictCliWfpEnabled: boolean;
  autoStartGateway: boolean;
  autoLaunchBrowser: boolean;
  autoLaunchClaudeDesktop: boolean;
  requireNetguardForClaude: boolean;
  aiDomains: string[];
  managedAppsSchemaVersion?: number;
  managedApps: ManagedAppConfig[];
  browserProfiles?: BrowserProfile[];
  urlRouter?: UrlRouterConfig;
}

export type CheckSeverity = "pass" | "warn" | "fail" | "pending";

export interface DiagnosticCheck {
  id: string;
  title: string;
  category: "core" | "security" | "coexistence" | "cli";
  status: CheckSeverity;
  summary: string;
  detail: string;
  fixable?: boolean;
  fixAction?: string;
}

export interface ExitIpInfo {
  ip: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  isp?: string;
  org?: string;
  asn?: string;
  latencyMs?: number;
  verifiedAt: string;
}

export interface GatewayStatus {
  running: boolean;
  blockedByKillSwitch: boolean;
  killSwitchReason?: string;
  guardConnected: boolean;
  guardElevated: boolean;
  wfpActive: boolean;
  wfpFilterCount: number;
  persistentClaudeLockActive: boolean;
  persistentClaudeFilterCount: number;
  bypassRouteActive: boolean;
  browserRunning: boolean;
  browserInstalled: boolean;
  browserPath?: string;
  fpBrowserInstalled?: boolean;
  fpBrowserPath?: string;
  webStoreExtInstalled?: boolean;
  claudeDesktopFound: boolean;
  claudeDesktopPath?: string;
  claudeCliFound: boolean;
  detectedPhysicalNic?: string;
  detectedPhysicalGateway?: string;
  detectedConflicts: string[];
  exitIp?: ExitIpInfo;
  runningBrowserProfiles?: string[];
  runningAdspowerProfiles?: string[];
  secondaryNodePorts?: Record<string, number>;
  activeAccountSession?: ActiveAccountSession | null;
  logs: string[];
}

export interface DownloadProgress {
  stage: "downloading" | "extracting" | "done" | "error";
  downloadedBytes: number;
  totalBytes: number;
  message: string;
}

export interface EnvVarHealth {
  scope: "user" | "machine" | "process" | string;
  key: string;
  value: string;
  hostPort?: string;
  alive?: boolean;
}

export interface SystemProxyStatus {
  enabled: boolean;
  server?: string;
  hostPort?: string;
  alive: boolean;
  autoConfigUrl?: string;
}

export interface ManagedAppRuntimeStatus {
  id: string;
  name: string;
  builtin: boolean;
  installed: boolean;
  resolvedPath?: string;
  running: boolean;
  pids: number[];
  proxyMode: AppProxyMode;
  wfpLock: boolean;
  health: "clean" | "dead_proxy" | "mismatch" | "stopped";
  diagnosis: string;
  envVars: EnvVarHealth[];
  needsCleanRelaunch: boolean;
}

export interface AppEnvSnapshot {
  systemProxy: SystemProxyStatus;
  registryProxyVars: EnvVarHealth[];
  apps: ManagedAppRuntimeStatus[];
  pollutedCount: number;
  scannedAt: string;
}

export type AccountStatus = "active" | "standby" | "restricted" | "banned";

export type AccountEnvType = "fingerprint" | "local" | "custom";

export type AccountNodeSource = "none" | "netguard" | "clash_verge" | "custom";

export type AccountBrowserKind = "netguard" | "adspower" | "none";

export interface AccountQuotaPool {
  id: string;
  label: string;
  remainingPct: number;
  resetHours: number;
  resetAt?: string | null;
}

export interface AccountQuotaConfig {
  enabled: boolean;
  planTier: string;
  expiresAt?: string | null;
  pools: AccountQuotaPool[];
}

export interface AdsPowerConfigStatus {
  baseUrl: string;
  hasApiKey: boolean;
  apiKeyMasked?: string | null;
}

export interface AdsPowerProfileItem {
  userId: string;
  serialNumber: string;
  name: string;
  groupName: string;
  remark: string;
}

export interface AdsPowerProfilesSnapshot {
  connected: boolean;
  baseUrl: string;
  profiles: AdsPowerProfileItem[];
  error?: string | null;
}

export interface AccountEnvPreset {
  id: string;
  name: string;
  envType: AccountEnvType;
}

export interface ClashVergeNodeItem {
  name: string;
  nodeType: string;
  isGroup: boolean;
}

export interface ClashVergeListenerItem {
  name: string;
  listenerType: string;
  port: number;
  proxy: string;
}

export interface ClashVergeNodesSnapshot {
  detected: boolean;
  sourcePath?: string | null;
  mixedPort?: number | null;
  listeners?: ClashVergeListenerItem[];
  groups: ClashVergeNodeItem[];
  proxies: ClashVergeNodeItem[];
}

export interface AccountRecord {
  id: string;
  label: string;
  provider: string;
  email: string;
  password: string;
  totpSecret?: string | null;
  recoveryCodes?: string | null;
  recoveryEmail?: string | null;
  envType: AccountEnvType;
  environmentName: string;
  environmentProfile?: string | null;
  browserKind?: AccountBrowserKind;
  adspowerUserId?: string | null;
  adspowerSerialNumber?: string | null;
  adspowerProfileName?: string | null;
  quota?: AccountQuotaConfig | null;
  linkedNodeSource?: AccountNodeSource;
  linkedNodeId?: string | null;
  linkedNodeName?: string | null;
  linkedBrowserProfileId?: string | null;
  linkedProxyPort?: number | null;
  purpose: string;
  tags: string[];
  status: AccountStatus;
  notes?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ActiveAccountSession {
  accountId: string;
  accountLabel: string;
  email: string;
  nodeSource: AccountNodeSource | string;
  nodeName: string;
  proxyUrl: string;
  localPort: number;
  verifiedExitIp?: ExitIpInfo | null;
  browserKind?: AccountBrowserKind | string;
  browserProfileId?: string | null;
  adspowerUserId?: string | null;
  adspowerProfileLabel?: string | null;
  activatedAt: string;
}

export interface AccountLaunchOutcome {
  message: string;
  config: AppConfig;
  accounts: AccountRecord[];
  status: GatewayStatus;
  session: ActiveAccountSession;
}
