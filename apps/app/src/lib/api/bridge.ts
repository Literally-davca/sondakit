import { invoke } from '@tauri-apps/api/core';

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
  platform: 'windows' | 'android' | 'mac_os' | 'linux';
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
  isWorkOrMdmManaged: boolean;
  activeTransport: string;
  isValidated: boolean;
  isMetered: boolean;
  hasCaptivePortal: boolean;
  interfaceName: string;
  dnsServers: string[];
  privateDnsActive: boolean;
  privateDnsServer: string | null;
  linkAddresses: string[];
  mtu: number | null;
  foregroundServiceRunning: boolean;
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
  risk: 'RR_NORISK' | 'RR_ROLLBACK' | 'RR_NOROLLBACK';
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

export interface StorageStatePayload {
  theme: string;
  viewMode: string;
  storageMode: string;
  dbPath: string;
  snapshots: StoredSnapshotSummary[];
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

export async function fetchEnvironmentContext(): Promise<EnvironmentContext> {
  if (!isTauriRuntime()) {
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
  return invoke<EnvironmentContext>('get_environment_context');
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
  return invoke<SettingsPanelResponse>('open_android_settings_panel', { panel });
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
      snapshots: [],
      auditLog: [],
      rollbackEntries: [],
    };
  }
  return invoke<StorageStatePayload>('get_storage_state');
}

export async function saveUiPreference(key: 'theme' | 'viewMode', value: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('save_ui_preference', { key, value });
}
