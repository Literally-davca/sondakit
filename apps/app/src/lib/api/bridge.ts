import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export type PlatformKind = 'windows' | 'android' | 'mac_os' | 'linux';
export type DiagnosisStatus = 'DS_CONFIRMED' | 'DS_REJECTED' | 'DS_INDETERMINATE' | 'DS_PASSTHROUGH';
export type RepairRisk = 'RR_NORISK' | 'RR_ROLLBACK' | 'RR_NOROLLBACK';
export type CascadePhase =
  | 'phase0_context'
  | 'phase1_physical_link'
  | 'phase2_ip_routing_vpn_proxy'
  | 'phase3_connectivity'
  | 'phase4_name_time_trust'
  | 'phase5_subsystems_hardware';
export type ProblemDomain =
  | 'all'
  | 'network'
  | 'printer'
  | 'performance_disk'
  | 'audio_bluetooth'
  | 'vpn_proxy_auth';
export type PhaseState = 'pending' | 'running' | 'passed' | 'warning' | 'root_cause' | 'skipped';
export type RunMode =
  | 'full_cascade'
  | 'problem_picker'
  | 'demo_short_circuit'
  | 'demo_healthy'
  | 'demo_worsening_trend';
export type FrequencyTier = 'very_common' | 'common' | 'occasional' | 'rare';

export interface PowerStatus {
  source: 'ac' | 'battery' | 'unknown';
  batteryPercent: number | null;
  charging: boolean | null;
}

export interface PlatformLimitNotice {
  code: string;
  titleKey: string;
  detailKey: string;
}

export interface EnvironmentContext {
  platform: PlatformKind;
  osName: string;
  osVersion: string;
  architecture: string;
  hostnameRedacted: string;
  privilegeLevel: 'standard' | 'elevated' | 'sandboxed';
  power: PowerStatus;
  managementMode: 'personal' | 'domain_joined' | 'mdm_managed' | 'unknown';
  storageMode: 'portable' | 'installed';
  dataDirectory: string;
  platformLimits: PlatformLimitNotice[];
  collectedAt: string;
}

export interface EvidenceItem {
  key: string;
  label: string;
  value: string;
  numericMetric: number | null;
}

export interface RepairDescriptor {
  actionId: string;
  risk: RepairRisk;
  titleKey: string;
  descriptionKey: string;
  affectsManagedPolicy: boolean;
  requiresUac: boolean;
  beforePreview: string;
  afterPreview: string;
  androidPanel: string | null;
  navigationSteps: string[];
}

export interface ProbeResult {
  probeId: string;
  phase: CascadePhase;
  domain: ProblemDomain;
  frequency: FrequencyTier;
  status: DiagnosisStatus;
  severity: 'info' | 'warning' | 'critical';
  titleKey: string;
  causeKey: string;
  remediationKey: string;
  indeterminateReason: string | null;
  evidence: EvidenceItem[];
  repair: RepairDescriptor | null;
  durationMs: number;
}

export interface PhaseExecution {
  phase: CascadePhase;
  labelKey: string;
  state: PhaseState;
  skipReason: string | null;
  results: ProbeResult[];
}

export interface RunSummaryCounts {
  confirmed: number;
  rejected: number;
  indeterminate: number;
  passthrough: number;
  skippedPhases: number;
}

export interface CascadeRun {
  id: string;
  startedAt: string;
  completedAt: string;
  mode: RunMode;
  targetDomain: ProblemDomain;
  environment: EnvironmentContext;
  phases: PhaseExecution[];
  rootCauseProbeId: string | null;
  summary: RunSummaryCounts;
}

export interface CascadeProgress {
  completedChecks: number;
  totalChecks: number;
  phase: CascadePhase;
  labelKey: string;
  probeId: string;
  elapsedMs: number;
  estimatedRemainingMs: number;
}

export interface StoredRunSummary {
  id: string;
  createdAt: string;
  mode: RunMode;
  targetDomain: ProblemDomain;
  rootCauseProbeId: string | null;
  confirmedCount: number;
  skippedPhases: number;
}

export interface DiffFinding {
  probeId: string;
  titleKey: string;
  previousStatus: DiagnosisStatus | null;
  currentStatus: DiagnosisStatus | null;
}

export interface TrendDelta {
  probeId: string;
  evidenceKey: string;
  label: string;
  previousValue: number;
  currentValue: number;
  delta: number;
}

export interface RunDiff {
  olderRunId: string;
  newerRunId: string;
  newFindings: DiffFinding[];
  resolvedFindings: DiffFinding[];
  unchangedFindings: DiffFinding[];
  worseningTrends: TrendDelta[];
}

export interface NetworkAdapterSummary {
  name: string;
  description: string;
  interfaceType: string;
  operStatus: string;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  dnsServers: string[];
  mtu: number | null;
  dhcpEnabled: boolean | null;
}

export interface SystemEventEntry {
  channel: string;
  provider: string;
  eventId: number;
  level: string;
  timeCreated: string;
  messagePreview: string;
}

export interface UacSpikeStatus {
  supported: boolean;
  registryPath: string;
  valueName: string;
  currentState: string;
  requiresUac: boolean;
}

export interface UacSpikeOutcome {
  action: string;
  beforeState: string;
  afterState: string;
  elevatedHelperRan: boolean;
  verifiedByNonAdminRead: boolean;
  message: string;
}

export interface AndroidEnvironmentSnapshot {
  androidRelease: string;
  sdkInt: number;
  deviceModel: string;
  batteryPercent: number | null;
  charging: boolean | null;
  powerSource: string;
  batteryHealth?: string | null;
  storageTotalBytes?: number | null;
  storageFreeBytes?: number | null;
  isWorkOrMdmManaged: boolean;
  activeTransport: string;
  isVpnActive?: boolean;
  isValidated: boolean;
  isMetered: boolean;
  hasCaptivePortal: boolean;
  interfaceName: string;
  dnsServers: string[];
  privateDnsActive: boolean;
  privateDnsServer: string | null;
  httpProxy?: string | null;
  linkAddresses: string[];
  mtu: number | null;
  wifiSsid?: string | null;
  wifiRssiDbm?: number | null;
  wifiLinkSpeedMbps?: number | null;
  wifiStrongestNeighborDbm?: number | null;
  wifiScanBudgetRemaining?: number;
  nearbyWifiGranted?: boolean;
  localNetworkGranted?: boolean;
  foregroundServiceRunning: boolean;
}

export interface PermissionResponse {
  granted: boolean;
  requested: boolean;
  note: string;
}

export interface Phase1SpikePayload {
  sqliteOk: boolean;
  sqlitePath: string;
  storageMode: string;
  snapshotCount: number;
  networkReadOk: boolean;
  networkReadNote: string;
  networkAdapters: NetworkAdapterSummary[];
  eventLogReadOk: boolean;
  eventLogNote: string;
  recentEvents: SystemEventEntry[];
  uacStatus: UacSpikeStatus;
  androidSnapshot: AndroidEnvironmentSnapshot | null;
  androidBridgeNote: string;
}

export interface StoredSnapshotSummary {
  id: string;
  createdAt: string;
  osName: string;
  osVersion: string;
  privilegeLevel: string;
  powerSource: string;
}

export interface AuditRecord {
  id: string;
  timestamp: string;
  actionId: string;
  risk: RepairRisk;
  actor: string;
  beforeState: string;
  afterState: string;
  outcome: string;
  verificationPassed: boolean | null;
}

export interface RollbackEntry {
  id: string;
  createdAt: string;
  actionId: string;
  titleKey: string;
  beforePayloadJson: string;
  afterPayloadJson: string;
  revertedAt: string | null;
}

export interface RepairExecutionOutcome {
  actionId: string;
  risk: RepairRisk;
  beforeState: string;
  afterState: string;
  verified: boolean;
  outcomeCode: string;
  message: string;
  rollbackRecommended: boolean;
  auditRecord: AuditRecord;
  rollbackEntry: RollbackEntry | null;
}

export interface AnonymizeOptions {
  redactUsernames: boolean;
  redactFilePaths: boolean;
  redactSerialNumbers: boolean;
  redactPublicIps: boolean;
  redactWifiIdentifiers: boolean;
}

export interface ReportBundle {
  schemaVersion: string;
  appName: string;
  appVersion: string;
  generatedAt: string;
  readOnlyImport: boolean;
  anonymization: AnonymizeOptions;
  run: CascadeRun;
}

export interface RenderedReportExport {
  bundle: ReportBundle;
  jsonContent: string;
  htmlContent: string;
  suggestedBasename: string;
}

export interface ShareReportResponse {
  shared: boolean;
  note: string;
}

export interface ToolRunRecord {
  id: string;
  createdAt: string;
  toolId: string;
  target: string;
  status: string;
  summary: string;
  detailsJson: string;
}

export interface StorageStatePayload {
  theme: string;
  viewMode: string;
  storageMode: string;
  dbPath: string;
  demoRepairProfile: string;
  snapshots: StoredSnapshotSummary[];
  runs: StoredRunSummary[];
  toolRuns?: ToolRunRecord[];
  auditLog: AuditRecord[];
  rollbackEntries: RollbackEntry[];
}

export interface SettingsPanelResponse {
  opened: boolean;
  actionUsed: string;
  note: string;
}

export interface ForegroundServiceResponse {
  running: boolean;
  note: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

// Stateful in-memory preview fallback for browser / Vitest verification
const previewRuns: CascadeRun[] = [];
const previewToolRuns: ToolRunRecord[] = [];
const previewAudit: AuditRecord[] = [];
const previewRollbacks: RollbackEntry[] = [];
let previewProfile = 'baseline';

function isPreviewAndroid(): boolean {
  if (typeof window === 'undefined') return false;
  return new URLSearchParams(window.location.search).get('platform') === 'android';
}

function makePreviewEnv(): EnvironmentContext {
  if (isPreviewAndroid()) {
    return {
      platform: 'android',
      osName: 'Android',
      osVersion: 'Android 16 (API 36)',
      architecture: 'aarch64',
      hostnameRedacted: 'android-device',
      privilegeLevel: 'sandboxed',
      power: { source: 'battery', batteryPercent: 78, charging: false },
      managementMode: 'personal',
      storageMode: 'installed',
      dataDirectory: '/data/user/0/org.sondakit.client/files',
      platformLimits: [
        {
          code: 'android.arp_blocked',
          titleKey: 'limits.android.arp.title',
          detailKey: 'limits.android.arp.detail',
        },
        {
          code: 'android.wifi_scan_throttled',
          titleKey: 'limits.android.wifiThrottle.title',
          detailKey: 'limits.android.wifiThrottle.detail',
        },
        {
          code: 'android.settings_panel_only',
          titleKey: 'limits.android.settingsPanel.title',
          detailKey: 'limits.android.settingsPanel.detail',
        },
      ],
      collectedAt: new Date().toISOString(),
    };
  }
  return {
    platform: 'windows',
    osName: 'Windows 11',
    osVersion: 'Browser Preview Mode',
    architecture: 'x86_64',
    hostnameRedacted: 'PRE***',
    privilegeLevel: 'standard',
    power: { source: 'ac', batteryPercent: 95, charging: false },
    managementMode: 'personal',
    storageMode: 'portable',
    dataDirectory: './data',
    platformLimits: [
      {
        code: 'windows.non_admin_smart',
        titleKey: 'limits.windows.nonAdminSmart.title',
        detailKey: 'limits.windows.nonAdminSmart.detail',
      },
    ],
    collectedAt: new Date().toISOString(),
  };
}

function buildPreviewRun(mode: RunMode, targetDomain: ProblemDomain): CascadeRun {
  const now = new Date().toISOString();
  const id = `preview-run-${previewRuns.length + 1}`;
  const isShortCircuit = mode === 'demo_short_circuit';
  const isWorsening = mode === 'demo_worsening_trend';

  const phases: PhaseExecution[] = [
    {
      phase: 'phase0_context',
      labelKey: 'cascade.phase.0',
      state: 'passed',
      skipReason: null,
      results: [
        {
          probeId: 'phase0.env.context',
          phase: 'phase0_context',
          domain: 'all',
          frequency: 'very_common',
          status: 'DS_REJECTED',
          severity: 'info',
          titleKey: 'probe.phase0.env.title',
          causeKey: 'probe.phase0.env.cause',
          remediationKey: 'probe.phase0.env.remediation',
          indeterminateReason: null,
          evidence: [{ key: 'os', label: 'OS', value: 'Windows 11 Preview', numericMetric: null }],
          repair: null,
          durationMs: 2,
        },
      ],
    },
    {
      phase: 'phase1_physical_link',
      labelKey: 'cascade.phase.1',
      state: isShortCircuit ? 'root_cause' : 'passed',
      skipReason: null,
      results: [
        {
          probeId: 'phase1.link.interface_state',
          phase: 'phase1_physical_link',
          domain: 'network',
          frequency: 'very_common',
          status: isShortCircuit ? 'DS_CONFIRMED' : 'DS_REJECTED',
          severity: isShortCircuit ? 'critical' : 'info',
          titleKey: 'probe.phase1.link.title',
          causeKey: 'probe.phase1.link.cause',
          remediationKey: 'probe.phase1.link.remediation',
          indeterminateReason: null,
          evidence: [
            {
              key: 'oper_status',
              label: 'Adapter operational status',
              value: isShortCircuit ? 'Down (No carrier)' : 'Up (Wi-Fi)',
              numericMetric: isShortCircuit ? 1 : 0,
            },
          ],
          repair: isShortCircuit
            ? {
                actionId: 'repair.demo.navigated_network',
                risk: 'RR_NOROLLBACK',
                titleKey: 'repair.link.nav.title',
                descriptionKey: 'repair.link.nav.desc',
                affectsManagedPolicy: false,
                requiresUac: false,
                beforePreview: 'Adapter disconnected',
                afterPreview: 'Open OS Network Settings',
                androidPanel: 'internet',
                navigationSteps: [
                  'Verify Wi-Fi is enabled or Ethernet link LED is lit.',
                  'Reconnect to your network.',
                  'Return to Sondakit to re-verify.',
                ],
              }
            : null,
          durationMs: 3,
        },
      ],
    },
    {
      phase: 'phase2_ip_routing_vpn_proxy',
      labelKey: 'cascade.phase.2',
      state: isShortCircuit ? 'skipped' : isWorsening && previewProfile !== 'remediated' ? 'warning' : 'passed',
      skipReason: isShortCircuit
        ? 'Short-circuited: blocking root cause confirmed in Phase 1 (phase1.link.interface_state).'
        : null,
      results: isShortCircuit
        ? []
        : [
            {
              probeId: 'phase2.vpn.kill_switch',
              phase: 'phase2_ip_routing_vpn_proxy',
              domain: 'vpn_proxy_auth',
              frequency: 'common',
              status: isWorsening && previewProfile !== 'remediated' ? 'DS_CONFIRMED' : 'DS_REJECTED',
              severity: isWorsening && previewProfile !== 'remediated' ? 'warning' : 'info',
              titleKey: 'probe.phase2.vpnKillSwitch.title',
              causeKey: 'probe.phase2.vpnKillSwitch.cause',
              remediationKey: 'probe.phase2.vpnKillSwitch.remediation',
              indeterminateReason: null,
              evidence: [
                {
                  key: 'stale_routes',
                  label: 'Stale routes',
                  value: isWorsening ? '2 stale routes' : '0',
                  numericMetric: isWorsening ? 2 : 0,
                },
              ],
              repair:
                isWorsening && previewProfile !== 'remediated'
                  ? {
                      actionId: 'repair.demo.guided_config',
                      risk: 'RR_ROLLBACK',
                      titleKey: 'repair.guided.demo.title',
                      descriptionKey: 'repair.guided.demo.desc',
                      affectsManagedPolicy: false,
                      requiresUac: false,
                      beforePreview: 'demo_repair_profile = baseline',
                      afterPreview: 'demo_repair_profile = remediated (reversible)',
                      androidPanel: null,
                      navigationSteps: [],
                    }
                  : null,
              durationMs: 3,
            },
            {
              probeId: 'phase2.proxy.desync',
              phase: 'phase2_ip_routing_vpn_proxy',
              domain: 'vpn_proxy_auth',
              frequency: 'common',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase2.proxyDesync.title',
              causeKey: 'probe.phase2.proxyDesync.cause',
              remediationKey: 'probe.phase2.proxyDesync.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'wininet_proxy', label: 'WinINET (browser) proxy', value: 'Direct (disabled)', numericMetric: null },
                { key: 'winhttp_proxy', label: 'WinHTTP (system services) proxy', value: 'DIRECT', numericMetric: null },
                { key: 'corporate_pac_protected', label: 'Corporate / PAC safeguard', value: 'Personal device', numericMetric: null },
              ],
              repair: null,
              durationMs: 2,
            },
          ],
    },
    {
      phase: 'phase3_connectivity',
      labelKey: 'cascade.phase.3',
      state: isShortCircuit ? 'skipped' : isWorsening ? 'warning' : 'passed',
      skipReason: isShortCircuit
        ? 'Short-circuited: blocking root cause confirmed in Phase 1 (phase1.link.interface_state).'
        : null,
      results: isShortCircuit
        ? []
        : [
            {
              probeId: 'phase3.captive_portal.ncsi',
              phase: 'phase3_connectivity',
              domain: 'network',
              frequency: 'very_common',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase3.captivePortal.title',
              causeKey: 'probe.phase3.captivePortal.cause',
              remediationKey: 'probe.phase3.captivePortal.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'ncsi_verdict', label: 'NCSI classification', value: 'Clear (200 Microsoft Connect Test)', numericMetric: null },
                { key: 'raw_internet_tcp_ok', label: 'Direct TCP 1.1.1.1:443', value: 'true', numericMetric: null },
              ],
              repair: null,
              durationMs: 24,
            },
            {
              probeId: 'phase3.ipv6.happy_eyeballs',
              phase: 'phase3_connectivity',
              domain: 'network',
              frequency: 'occasional',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase3.ipv6.title',
              causeKey: 'probe.phase3.ipv6.cause',
              remediationKey: 'probe.phase3.ipv6.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'has_global_ipv6', label: 'Global IPv6 address assigned', value: 'false (IPv4-only network — no false alarm)', numericMetric: null },
                { key: 'ipv4_tcp_443_ms', label: 'AF_INET TCP 1.1.1.1:443', value: 'OK (14 ms)', numericMetric: 14 },
              ],
              repair: null,
              durationMs: 14,
            },
            {
              probeId: 'phase3.mtu.pmtud_blackhole',
              phase: 'phase3_connectivity',
              domain: 'network',
              frequency: 'rare',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase3.pmtud.title',
              causeKey: 'probe.phase3.pmtud.cause',
              remediationKey: 'probe.phase3.pmtud.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'interface_mtu', label: 'Interface MTU', value: '1500 bytes', numericMetric: 1500 },
                { key: 'discovered_path_mtu', label: 'Discovered Path MTU (DF)', value: '1500 bytes (1 probe fast-path)', numericMetric: 1500 },
              ],
              repair: null,
              durationMs: 12,
            },
            {
              probeId: 'phase3.sockets.tw_cw',
              phase: 'phase3_connectivity',
              domain: 'network',
              frequency: 'rare',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase3.sockets.title',
              causeKey: 'probe.phase3.sockets.cause',
              remediationKey: 'probe.phase3.sockets.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'total_time_wait', label: 'Total TIME_WAIT sockets', value: '8', numericMetric: 8 },
                { key: 'total_close_wait', label: 'Total CLOSE_WAIT sockets', value: '0', numericMetric: 0 },
              ],
              repair: null,
              durationMs: 3,
            },
            {
              probeId: 'phase3.connectivity.dns_cache',
              phase: 'phase3_connectivity',
              domain: 'network',
              frequency: 'very_common',
              status: isWorsening ? 'DS_CONFIRMED' : 'DS_REJECTED',
              severity: isWorsening ? 'warning' : 'info',
              titleKey: 'probe.phase3.connectivity.title',
              causeKey: 'probe.phase3.connectivity.cause',
              remediationKey: 'probe.phase3.connectivity.remediation',
              indeterminateReason: null,
              evidence: [
                {
                  key: 'stale_dns_entries',
                  label: 'Stale cache entries',
                  value: isWorsening ? '6 stale records' : '0',
                  numericMetric: isWorsening ? 6 : 0,
                },
              ],
              repair: isWorsening
                ? {
                    actionId: 'repair.demo.flush_session_cache',
                    risk: 'RR_NORISK',
                    titleKey: 'repair.norisk.cache.title',
                    descriptionKey: 'repair.norisk.cache.desc',
                    affectsManagedPolicy: false,
                    requiresUac: false,
                    beforePreview: 'Transient cache warm',
                    afterPreview: 'Transient cache flushed',
                    androidPanel: null,
                    navigationSteps: [],
                  }
                : null,
              durationMs: 2,
            },
          ],
    },
    {
      phase: 'phase4_name_time_trust',
      labelKey: 'cascade.phase.4',
      state: isShortCircuit ? 'skipped' : 'passed',
      skipReason: isShortCircuit
        ? 'Short-circuited: blocking root cause confirmed in Phase 1 (phase1.link.interface_state).'
        : null,
      results: isShortCircuit
        ? []
        : [
            {
              probeId: 'phase4.dns.split_resolution',
              phase: 'phase4_name_time_trust',
              domain: 'vpn_proxy_auth',
              frequency: 'common',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase4.dns.title',
              causeKey: 'probe.phase4.dns.cause',
              remediationKey: 'probe.phase4.dns.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'dns_system_server', label: 'System DNS server', value: '192.168.1.1 -> [104.16.132.229]', numericMetric: null },
                { key: 'dns_https_type65', label: 'RFC 9460 HTTPS (Type 65) record', value: 'Present', numericMetric: null },
                { key: 'dns_doh_canary', label: 'Firefox DoH canary (use-application-dns.net)', value: 'Not blocked', numericMetric: null },
              ],
              repair: null,
              durationMs: 18,
            },
            {
              probeId: 'phase4.time.clock_skew',
              phase: 'phase4_name_time_trust',
              domain: 'vpn_proxy_auth',
              frequency: 'occasional',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase4.clockSkew.title',
              causeKey: 'probe.phase4.clockSkew.cause',
              remediationKey: 'probe.phase4.clockSkew.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'ntp_server', label: 'SNTP reference server', value: 'time.cloudflare.com (stratum 3)', numericMetric: null },
                { key: 'clock_offset_abs_seconds', label: 'Clock offset', value: '+0.12 s', numericMetric: 0.12 },
              ],
              repair: null,
              durationMs: 22,
            },
            {
              probeId: 'phase4.trust.rootca_llmnr',
              phase: 'phase4_name_time_trust',
              domain: 'vpn_proxy_auth',
              frequency: 'rare',
              status: 'DS_REJECTED',
              severity: 'info',
              titleKey: 'probe.phase4.trustLlmnr.title',
              causeKey: 'probe.phase4.trustLlmnr.cause',
              remediationKey: 'probe.phase4.trustLlmnr.remediation',
              indeterminateReason: null,
              evidence: [
                { key: 'root_ca_count', label: 'Windows ROOT CA certificates', value: '48', numericMetric: 48 },
                { key: 'llmnr_enabled', label: 'LLMNR multicast fallback', value: 'Enabled (Windows default)', numericMetric: null },
              ],
              repair: null,
              durationMs: 4,
            },
          ],
    },
    {
      phase: 'phase5_subsystems_hardware',
      labelKey: 'cascade.phase.5',
      state: isShortCircuit ? 'skipped' : isWorsening ? 'warning' : 'passed',
      skipReason: isShortCircuit
        ? 'Short-circuited: blocking root cause confirmed in Phase 1 (phase1.link.interface_state).'
        : null,
      results: isShortCircuit
        ? []
        : [
            {
              probeId: 'phase5.storage.smart_trend',
              phase: 'phase5_subsystems_hardware',
              domain: 'performance_disk',
              frequency: 'common',
              status: isWorsening ? 'DS_CONFIRMED' : 'DS_REJECTED',
              severity: isWorsening ? 'critical' : 'info',
              titleKey: 'probe.phase5.storage.title',
              causeKey: 'probe.phase5.storage.cause',
              remediationKey: 'probe.phase5.storage.remediation',
              indeterminateReason: null,
              evidence: [
                {
                  key: 'smart_attr_197',
                  label: 'SMART 197 Current Pending Sectors (fixture)',
                  value: isWorsening ? '14 sectors (up from 2)' : '2 sectors (baseline)',
                  numericMetric: isWorsening ? 14 : 2,
                },
              ],
              repair: isWorsening
                ? {
                    actionId: 'repair.navigated.backup_disk',
                    risk: 'RR_NOROLLBACK',
                    titleKey: 'repair.storage.backup.title',
                    descriptionKey: 'repair.storage.backup.desc',
                    affectsManagedPolicy: false,
                    requiresUac: false,
                    beforePreview: 'Storage wear rising',
                    afterPreview: 'Back up immediately; do not run fsck',
                    androidPanel: null,
                    navigationSteps: [
                      'Copy critical files to external/cloud storage immediately.',
                      'Do NOT run fsck or chkdsk /r on a failing disk.',
                    ],
                  }
                : null,
              durationMs: 4,
            },
          ],
    },
  ];

  const confirmed = phases.flatMap((p) => p.results).filter((r) => r.status === 'DS_CONFIRMED').length;
  const rejected = phases.flatMap((p) => p.results).filter((r) => r.status === 'DS_REJECTED').length;
  const skippedPhases = phases.filter((p) => p.state === 'skipped').length;

  const run: CascadeRun = {
    id,
    startedAt: now,
    completedAt: now,
    mode,
    targetDomain,
    environment: makePreviewEnv(),
    phases,
    rootCauseProbeId: isShortCircuit ? 'phase1.link.interface_state' : null,
    summary: {
      confirmed,
      rejected,
      indeterminate: 0,
      passthrough: 0,
      skippedPhases,
    },
  };
  previewRuns.unshift(run);
  return run;
}

export async function fetchEnvironmentContext(): Promise<EnvironmentContext> {
  if (!isTauriRuntime()) {
    return makePreviewEnv();
  }
  return invoke<EnvironmentContext>('get_environment_context');
}

export async function runCascade(
  mode: RunMode,
  targetDomain: ProblemDomain,
  onProgress?: (progress: CascadeProgress) => void,
): Promise<CascadeRun> {
  if (!isTauriRuntime()) {
    const started = Date.now();
    const run = buildPreviewRun(mode, targetDomain);
    const results = run.phases.flatMap((phase) =>
      phase.results.map((result) => ({ phase, result })),
    );
    for (const [index, item] of results.entries()) {
      const elapsedMs = Date.now() - started;
      onProgress?.({
        completedChecks: index + 1,
        totalChecks: results.length,
        phase: item.phase.phase,
        labelKey: item.phase.labelKey,
        probeId: item.result.probeId,
        elapsedMs,
        estimatedRemainingMs:
          results.length > index + 1
            ? Math.round((elapsedMs / (index + 1)) * (results.length - index - 1))
            : 0,
      });
      await new Promise((resolve) => setTimeout(resolve, 45));
    }
    run.completedAt = new Date().toISOString();
    return run;
  }
  const unlisten = onProgress
    ? await listen<CascadeProgress>('cascade-progress', (event) => onProgress(event.payload))
    : null;
  try {
    return await invoke<CascadeRun>('run_cascade', { mode, targetDomain });
  } finally {
    unlisten?.();
  }
}

export async function getDiagnosticRun(id: string): Promise<CascadeRun | null> {
  if (!isTauriRuntime()) {
    return previewRuns.find((r) => r.id === id) ?? null;
  }
  return invoke<CascadeRun | null>('get_diagnostic_run', { id });
}

export async function diffDiagnosticRuns(olderId: string, newerId: string): Promise<RunDiff | null> {
  if (!isTauriRuntime()) {
    const older = previewRuns.find((r) => r.id === olderId);
    const newer = previewRuns.find((r) => r.id === newerId);
    if (!older || !newer) return null;
    const oldMap = new Map(older.phases.flatMap((p) => p.results).map((r) => [r.probeId, r]));
    const newMap = new Map(newer.phases.flatMap((p) => p.results).map((r) => [r.probeId, r]));
    const newFindings: DiffFinding[] = [];
    const resolvedFindings: DiffFinding[] = [];
    const unchangedFindings: DiffFinding[] = [];
    const worseningTrends: TrendDelta[] = [];

    for (const [id, nr] of newMap.entries()) {
      const or = oldMap.get(id);
      const nAct = nr.status === 'DS_CONFIRMED' || nr.status === 'DS_INDETERMINATE';
      const oAct = or ? or.status === 'DS_CONFIRMED' || or.status === 'DS_INDETERMINATE' : false;
      if (nAct && !oAct) {
        newFindings.push({ probeId: id, titleKey: nr.titleKey, previousStatus: or?.status ?? null, currentStatus: nr.status });
      } else if (nAct && oAct) {
        unchangedFindings.push({ probeId: id, titleKey: nr.titleKey, previousStatus: or?.status ?? null, currentStatus: nr.status });
      }
      if (or) {
        for (const ev of nr.evidence) {
          const prevEv = or.evidence.find((e) => e.key === ev.key);
          if (ev.numericMetric !== null && prevEv?.numericMetric !== null && prevEv && ev.numericMetric > prevEv.numericMetric) {
            worseningTrends.push({
              probeId: id,
              evidenceKey: ev.key,
              label: ev.label,
              previousValue: prevEv.numericMetric,
              currentValue: ev.numericMetric,
              delta: ev.numericMetric - prevEv.numericMetric,
            });
          }
        }
      }
    }
    for (const [id, or] of oldMap.entries()) {
      const oAct = or.status === 'DS_CONFIRMED' || or.status === 'DS_INDETERMINATE';
      const nr = newMap.get(id);
      const nAct = nr ? nr.status === 'DS_CONFIRMED' || nr.status === 'DS_INDETERMINATE' : false;
      if (oAct && !nAct) {
        resolvedFindings.push({ probeId: id, titleKey: or.titleKey, previousStatus: or.status, currentStatus: nr?.status ?? null });
      }
    }
    return { olderRunId: olderId, newerRunId: newerId, newFindings, resolvedFindings, unchangedFindings, worseningTrends };
  }
  return invoke<RunDiff | null>('diff_diagnostic_runs', { olderId, newerId });
}

export async function executeRepairAction(
  actionId: string,
  confirmed: boolean,
): Promise<RepairExecutionOutcome> {
  if (!isTauriRuntime()) {
    const now = new Date().toISOString();
    const risk: RepairRisk =
      actionId === 'repair.demo.flush_session_cache'
        ? 'RR_NORISK'
        : actionId === 'repair.demo.guided_config'
          ? 'RR_ROLLBACK'
          : 'RR_NOROLLBACK';
    const beforeState = risk === 'RR_ROLLBACK' ? previewProfile : 'warm';
    if (risk === 'RR_ROLLBACK') {
      previewProfile = 'remediated';
    }
    const afterState = risk === 'RR_ROLLBACK' ? 'remediated' : 'flushed';
    const auditRecord: AuditRecord = {
      id: `audit-${previewAudit.length + 1}`,
      timestamp: now,
      actionId,
      risk,
      actor: confirmed ? 'user_confirmed' : 'automatic_norisk',
      beforeState,
      afterState,
      outcome: risk === 'RR_NOROLLBACK' ? 'navigated_to_os_settings' : 'verified_ok',
      verificationPassed: risk === 'RR_NOROLLBACK' ? null : true,
    };
    previewAudit.unshift(auditRecord);
    const rollbackEntry: RollbackEntry | null =
      risk === 'RR_ROLLBACK'
        ? {
            id: `rb-${previewRollbacks.length + 1}`,
            createdAt: now,
            actionId,
            titleKey: 'repair.guided.demo.title',
            beforePayloadJson: JSON.stringify({ profile: beforeState }),
            afterPayloadJson: JSON.stringify({ profile: afterState }),
            revertedAt: null,
          }
        : null;
    if (rollbackEntry) previewRollbacks.unshift(rollbackEntry);
    return {
      actionId,
      risk,
      beforeState,
      afterState,
      verified: true,
      outcomeCode: auditRecord.outcome,
      message: `Preview executed ${actionId} (${risk}).`,
      rollbackRecommended: false,
      auditRecord,
      rollbackEntry,
    };
  }
  return invoke<RepairExecutionOutcome>('execute_repair_action', { actionId, confirmed });
}

export async function revertRollbackEntry(rollbackId: string): Promise<RepairExecutionOutcome> {
  if (!isTauriRuntime()) {
    const now = new Date().toISOString();
    const entry = previewRollbacks.find((r) => r.id === rollbackId);
    if (entry) {
      entry.revertedAt = now;
    }
    previewProfile = 'baseline';
    const auditRecord: AuditRecord = {
      id: `audit-${previewAudit.length + 1}`,
      timestamp: now,
      actionId: `rollback:${entry?.actionId ?? rollbackId}`,
      risk: 'RR_ROLLBACK',
      actor: 'user_rollback',
      beforeState: 'remediated',
      afterState: 'baseline',
      outcome: 'rollback_verified_ok',
      verificationPassed: true,
    };
    previewAudit.unshift(auditRecord);
    return {
      actionId: entry?.actionId ?? rollbackId,
      risk: 'RR_ROLLBACK',
      beforeState: 'remediated',
      afterState: 'baseline',
      verified: true,
      outcomeCode: 'rollback_verified_ok',
      message: 'Restored baseline state (preview).',
      rollbackRecommended: false,
      auditRecord,
      rollbackEntry: null,
    };
  }
  return invoke<RepairExecutionOutcome>('revert_rollback_entry', { rollbackId });
}

export async function generateReportPreview(
  runId: string,
  options: AnonymizeOptions,
): Promise<RenderedReportExport> {
  if (!isTauriRuntime()) {
    const run = previewRuns.find((r) => r.id === runId) ?? buildPreviewRun('demo_healthy', 'all');
    const cleanRun: CascadeRun = JSON.parse(JSON.stringify(run));
    if (options.redactUsernames) {
      cleanRun.environment.hostnameRedacted = '<REDACTED-HOST>';
    }
    if (options.redactFilePaths) {
      cleanRun.environment.dataDirectory = '<REDACTED-PATH>';
    }
    const bundle: ReportBundle = {
      schemaVersion: 'sondakit.report.v1',
      appName: 'Sondakit',
      appVersion: '0.1.0',
      generatedAt: new Date().toISOString(),
      readOnlyImport: false,
      anonymization: options,
      run: cleanRun,
    };
    const jsonContent = JSON.stringify(bundle, null, 2);
    const htmlContent = `<!doctype html><html><body><h1>Sondakit Report (Preview)</h1><pre>${jsonContent.replace(/</g, '&lt;')}</pre></body></html>`;
    return {
      bundle,
      jsonContent,
      htmlContent,
      suggestedBasename: `sondakit-report-preview`,
    };
  }
  return invoke<RenderedReportExport>('generate_report_preview', { runId, options });
}

export async function saveReportFiles(
  runId: string,
  options: AnonymizeOptions,
): Promise<string[]> {
  if (!isTauriRuntime()) {
    return ['./data/reports/sondakit-report-preview.html', './data/reports/sondakit-report-preview.json'];
  }
  return invoke<string[]>('save_report_files', { runId, options });
}

export async function importTechnicianReport(jsonContent: string): Promise<ReportBundle> {
  if (!isTauriRuntime()) {
    const parsed = JSON.parse(jsonContent) as ReportBundle;
    if (parsed.schemaVersion !== 'sondakit.report.v1') {
      throw new Error(`Unsupported report schema: ${parsed.schemaVersion}`);
    }
    parsed.readOnlyImport = true;
    for (const ph of parsed.run.phases) {
      for (const r of ph.results) {
        r.repair = null;
      }
    }
    return parsed;
  }
  return invoke<ReportBundle>('import_technician_report', { jsonContent });
}

export async function shareReportAndroid(
  title: string,
  content: string,
): Promise<ShareReportResponse> {
  if (!isTauriRuntime()) {
    return { shared: false, note: 'Android share sheet is available on Android devices.' };
  }
  return invoke<ShareReportResponse>('share_report_android', { title, content });
}

export async function runToolboxTool(toolId: string, target: string): Promise<ToolRunRecord> {
  if (!isTauriRuntime()) {
    const rec: ToolRunRecord = {
      id: `tool-${previewToolRuns.length + 1}`,
      createdAt: new Date().toISOString(),
      toolId,
      target: target || '1.1.1.1',
      status: 'ok',
      summary: `Preview completed ${toolId} (${target || 'default target'}) cleanly.`,
      detailsJson: JSON.stringify({ toolId, target: target || 'default', mode: 'preview' }, null, 2),
    };
    previewToolRuns.unshift(rec);
    return rec;
  }
  return invoke<ToolRunRecord>('run_toolbox_tool', { toolId, target: target || null });
}

export async function runPhase1SpikeReads(): Promise<Phase1SpikePayload> {
  if (!isTauriRuntime()) {
    return {
      sqliteOk: true,
      sqlitePath: './data/sondakit.db (preview)',
      storageMode: 'Portable',
      snapshotCount: 1,
      networkReadOk: true,
      networkReadNote: 'Preview fixture (run inside Tauri for live Win32 IP Helper / Android Kotlin data).',
      networkAdapters: [
        {
          name: 'Wi-Fi',
          description: 'Preview Adapter',
          interfaceType: 'Wi-Fi',
          operStatus: 'Up',
          ipv4Addresses: ['192.168.1.42'],
          ipv6Addresses: ['fe80::1'],
          dnsServers: ['1.1.1.1'],
          mtu: 1500,
          dhcpEnabled: true,
        },
      ],
      eventLogReadOk: true,
      eventLogNote: 'Preview fixture (run inside Tauri for live Win32 Event Log read).',
      recentEvents: [],
      uacStatus: {
        supported: true,
        registryPath: 'HKLM\\SOFTWARE\\Sondakit\\SpikeDemo',
        valueName: 'State',
        currentState: 'not_present',
        requiresUac: true,
      },
      androidSnapshot: null,
      androidBridgeNote: 'Desktop preview mode.',
    };
  }
  return invoke<Phase1SpikePayload>('run_phase1_spike_reads');
}

export async function runUacSpikeAction(
  action: 'apply' | 'rollback',
  confirmed: boolean,
): Promise<UacSpikeOutcome> {
  return invoke<UacSpikeOutcome>('run_uac_spike_action', { action, confirmed });
}

export async function openAndroidSettingsPanel(panel: string): Promise<SettingsPanelResponse> {
  if (!isTauriRuntime()) {
    return {
      opened: true,
      actionUsed: `android.settings.panel.action.${panel.toUpperCase()}`,
      note: 'Preview simulation of Android Settings.Panel intent.',
    };
  }
  return invoke<SettingsPanelResponse>('open_android_settings_panel', { panel });
}

export async function requestAndroidPermission(permission: string): Promise<PermissionResponse> {
  if (!isTauriRuntime()) {
    return {
      granted: true,
      requested: true,
      note: `Preview simulated permission grant for ${permission}.`,
    };
  }
  return invoke<PermissionResponse>('request_android_permission', { permission });
}

export async function toggleAndroidForegroundService(
  active: boolean,
  label?: string,
): Promise<ForegroundServiceResponse> {
  return invoke<ForegroundServiceResponse>('toggle_android_foreground_service', {
    active,
    label: label ?? null,
  });
}

export async function fetchStorageState(): Promise<StorageStatePayload> {
  if (!isTauriRuntime()) {
    return {
      theme: 'light',
      viewMode: 'simple',
      storageMode: 'Portable',
      dbPath: './data/sondakit.db',
      demoRepairProfile: previewProfile,
      snapshots: [],
      runs: previewRuns.map((r) => ({
        id: r.id,
        createdAt: r.completedAt,
        mode: r.mode,
        targetDomain: r.targetDomain,
        rootCauseProbeId: r.rootCauseProbeId,
        confirmedCount: r.summary.confirmed,
        skippedPhases: r.summary.skippedPhases,
      })),
      toolRuns: [...previewToolRuns],
      auditLog: [...previewAudit],
      rollbackEntries: [...previewRollbacks],
    };
  }
  return invoke<StorageStatePayload>('get_storage_state');
}

export async function saveUiPreference(key: 'theme' | 'viewMode', value: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('save_ui_preference', { key, value });
}
