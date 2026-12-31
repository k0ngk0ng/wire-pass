export interface AiEntryPolicy {
  allow_run: boolean;
  allow_proxy: boolean;
  allowed_hosts: string[];
  inject_header: string | null;
  require_biometric: boolean;
}

export interface QuickUnlockSlotInfo {
  slot_id: string;
  label: string;
  provider: string;
  hardware_bound: boolean;
}

export interface DaemonStatus {
  locked: boolean;
  read_only: boolean;
  db_path: string;
  keyfile_path: string | null;
  db_name: string;
  entry_count: number;
  group_count: number;
  quick_unlock_slots: QuickUnlockSlotInfo[];
  circuit_tripped: boolean;
  active_leases: number;
  audit_entries: number;
  warm_ttl_secs: number;
  max_distinct_domains_in_window: number;
  backup_before_save: boolean;
  sync_system_ssh_agent: boolean;
  clear_ssh_agent_on_lock: boolean;
  ssh_loaded_keys: number;
}

export interface GroupNodeDto {
  uuid: string;
  name: string;
  icon_id: number;
  entry_count: number;
  is_recycle_bin: boolean;
  children: GroupNodeDto[];
}

export interface AttachmentMetaDto {
  name: string;
  size_bytes: number;
  mime_type: string;
  preview_kind: 'image' | 'pdf' | 'text' | 'none';
}

export interface AttachmentDataDto {
  name: string;
  size_bytes: number;
  mime_type: string;
  preview_kind: 'image' | 'pdf' | 'text' | 'none';
  data_b64: string;
}

export interface EntrySshPolicy {
  allowed: boolean;
  add_on_open: boolean;
  remove_on_close: boolean;
  confirm: boolean;
  attachment_name: string | null;
}

export interface LoadedSshEntryDto {
  uuid: string;
  title: string;
  group_path: string;
  auto_load: boolean;
  attachment_name: string | null;
}

export interface EntrySummaryDto {
  uuid: string;
  group_uuid: string;
  group_path: string;
  reference: string;
  title: string;
  username: string;
  url: string;
  urls?: string[];
  tags: string[];
  has_totp: boolean;
  has_ssh_key: boolean;
  ssh_auto_load: boolean;
  ssh_loaded: boolean;
  attachment_count: number;
  ai_policy: AiEntryPolicy;
  updated_at: string;
  history_count: number;
  in_recycle_bin: boolean;
  match_snippet?: string;
}

export interface HistoryItemDto {
  index: number;
  title: string;
  username: string;
  password: string;
  url: string;
  urls?: string[];
  notes: string;
  tags: string[];
  totp_secret: string | null;
  ssh_private_key_present: boolean;
  custom_fields: Record<string, string>;
  attachments: AttachmentMetaDto[];
  ai_policy: AiEntryPolicy;
  updated_at: string;
}

export interface EntryDetailDto {
  uuid: string;
  group_uuid: string;
  group_path: string;
  reference: string;
  title: string;
  username: string;
  password: string;
  url: string;
  urls?: string[];
  notes: string;
  tags: string[];
  totp_secret: string | null;
  totp_code: string | null;
  totp_remaining_secs: number | null;
  ssh_private_key_present: boolean;
  ssh_policy: EntrySshPolicy;
  ssh_loaded: boolean;
  ssh_candidate_attachments: string[];
  attachments: AttachmentMetaDto[];
  custom_fields: Record<string, string>;
  ai_policy: AiEntryPolicy;
  created_at: string;
  updated_at: string;
  history: HistoryItemDto[];
}

export interface EntryMutationInput {
  group_uuid?: string | null;
  group_name?: string | null;
  title: string;
  username?: string | null;
  password?: string | null;
  url?: string | null;
  urls?: string[] | null;
  notes?: string | null;
  tags?: string[] | null;
  totp_secret?: string | null;
  ssh_private_key?: string | null;
  custom_fields?: Record<string, string> | null;
  ai_policy?: AiEntryPolicy | null;
}

export interface DetectedBiometricDevice {
  id: string;
  name: string;
  vendor_id: number | null;
  product_id: number | null;
  path: string;
  serial_number?: string | null;
  transport: string;
  trust_boundary: string;
  driver: string;
  platform: string;
  supports_hmac_secret: boolean;
  supports_on_chip_enroll: boolean;
}

export type BioKeyMode = 'auto' | 'hid' | 'cdc';

export interface BioKeyHidEndpoint {
  path: string;
  serial: string;
  product: string;
  release_number: number;
  firmware_version: string;
  supports_smart_ring_led: boolean;
}

export interface BioKeyHidLiveStatus {
  active: boolean;
  mode: BioKeyMode;
  state: string;
  serial: string | null;
  slot: number | null;
  score: number | null;
  message: string | null;
}

export interface BioKeyHidStatusResponse {
  live: BioKeyHidLiveStatus;
  endpoints: BioKeyHidEndpoint[];
}

export interface BioKeyHidIdentifyResponse {
  serial: string;
  slot_id: number;
  score: number;
  events: Array<{ status: string; slot?: number; score?: number; command?: number; ack?: number }>;
}

export type BioKeyLedMode =
  | 'breathing'
  | 'flashing'
  | 'always_on'
  | 'always_off'
  | 'fade_in'
  | 'fade_out';

export type BioKeyLedColor = 'red' | 'blue' | 'purple' | 'green' | 'yellow' | 'cyan' | 'white';

export interface BioKeyDeviceInfo {
  port_path: string;
  baud_rate: number;
  system_id: number;
  capacity: number;
  slots: number[];
  template_count: number;
  security_level: number;
  packet_size_bytes: number;
  sensor_ok: boolean;
}

export interface BioKeyEnrollResult {
  enrolled_slot: number | null;
  device: BioKeyDeviceInfo;
}

export interface BioKeyBindResult {
  slot: QuickUnlockSlotInfo;
  device: BioKeyDeviceInfo;
  bound_slots: number[];
}

export interface AgentLease {
  lease_id: string;
  caller: string;
  allowed_entries: string[];
  allowed_entry_uuids?: string[];
  allowed_actions?: string[];
  allowed_methods?: string[];
  allowed_path_prefixes?: string[];
  expires_at: string;
  remaining_uses: number;
}

export type ApprovalDecisionKind = 'approve_once' | 'approve_lease' | 'deny';

export interface PendingApproval {
  request_id: string;
  version: number;
  challenge_nonce: string;
  caller: string;
  action: string;
  target: string;
  entry_uuids: string[];
  entry_titles: string[];
  method: string | null;
  path: string | null;
  reason: string | null;
  require_biometric: boolean;
  created_at: string;
  expires_at: string;
}

export interface ApprovalDecisionInput {
  decision: ApprovalDecisionKind;
  version: number;
  challenge_nonce: string;
  ttl_secs?: number | null;
  max_uses?: number | null;
  allowed_methods?: string[] | null;
  allowed_path_prefixes?: string[] | null;
  approver_device?: string | null;
}

export interface ApprovalHistoryItem {
  request_id: string;
  caller: string;
  action: string;
  target: string;
  entry_titles: string[];
  outcome: string;
  approver_device: string;
  decided_at: string;
}

export interface GatewayTokenDto {
  gateway_token: string;
  lease_id: string;
  caller: string;
  allowed_entry_uuids: string[];
  expires_at: string;
  remaining_uses: number;
}

export interface PairedApproverDevice {
  device_id: string;
  name: string;
  pub_key_b64: string;
  paired_at: string;
}

export interface ActiveLanPairing {
  pair_id: string;
  pair_code: string;
  desktop_pub_key_b64: string;
  lan_urls: string[];
  qr_payload: string;
  qr_svg: string;
  expires_at: string;
}

export interface LanApproverStatus {
  enabled: boolean;
  listen_addr: string | null;
  lan_urls: string[];
  paired_devices: PairedApproverDevice[];
  active_pairing: ActiveLanPairing | null;
}

export interface AuditEvent {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  entry_hash: string;
}

export interface MergeReport {
  entries_added: number;
  entries_updated: number;
  entries_deleted: number;
  groups_added: number;
}

export interface CloudFolderInfo {
  provider: string;
  label: string;
  path: string;
}

export type SyncTargetKind =
  | 'none'
  | 'webdav'
  | 's3'
  | 'onedrive'
  | 'google_drive'
  | 'dropbox'
  | 'sftp'
  | 'local_mirror';

export type SyncTarget =
  | { kind: 'none' }
  | { kind: 'local_mirror'; path: string }
  | {
      kind: 'webdav';
      url: string;
      username: string;
      password: string;
      bearer_token: string;
      allow_insecure_http: boolean;
    }
  | {
      kind: 's3';
      endpoint: string;
      region: string;
      bucket: string;
      key: string;
      access_key_id: string;
      secret_access_key: string;
      session_token: string;
      path_style: boolean;
      allow_insecure_http: boolean;
    }
  | {
      kind: 'onedrive';
      remote_path: string;
      client_id: string;
      access_token: string;
      refresh_token: string;
      api_base_url: string;
    }
  | {
      kind: 'google_drive';
      file_name: string;
      folder_id: string;
      client_id: string;
      access_token: string;
      refresh_token: string;
      api_base_url: string;
    }
  | {
      kind: 'dropbox';
      remote_path: string;
      client_id: string;
      access_token: string;
      refresh_token: string;
      content_base_url: string;
      api_base_url: string;
    }
  | {
      kind: 'sftp';
      host: string;
      port: number;
      username: string;
      remote_path: string;
      identity_file: string;
    };

export interface SyncStatusDto {
  kind: SyncTargetKind;
  enabled: boolean;
  summary: string;
  last_etag: string | null;
  last_synced_at: string | null;
  target: SyncTarget;
  cloud_folders: CloudFolderInfo[];
}

export interface ConnectionProbe {
  reachable: boolean;
  remote_exists: boolean;
  etag: string | null;
  size_bytes: number | null;
}

export interface RemoteSyncResult {
  action: 'disabled' | 'up_to_date' | 'uploaded' | 'downloaded' | 'merged';
  entries_added: number;
  entries_updated: number;
  entries_deleted: number;
  groups_added: number;
  etag: string | null;
  synced_at: string;
}

export interface BackupTargetConfig {
  path: string;
  enabled: boolean;
  label: string;
  max_keep: number;
}

export interface BackupTargetResult {
  path: string;
  label: string;
  status: 'copied' | 'unchanged' | 'missing' | 'error';
  backup_file: string | null;
  pruned_count: number;
  error: string | null;
}

export interface BackupRunReport {
  source_path: string;
  timestamp: string;
  copied: number;
  unchanged: number;
  failed: number;
  results: BackupTargetResult[];
}

export interface BackupStatusDto {
  targets: BackupTargetConfig[];
  interval_mins: number;
  last_report: BackupRunReport | null;
  cloud_folders: CloudFolderInfo[];
}

export interface BrowserIntegrationStatus {
  id: string;
  name: string;
  enabled: boolean;
  manifest_path: string;
}

export interface BrowserExtensionInstallResult {
  mode: 'store' | 'local_unpacked';
  browser: string;
  browser_name: string;
  extension_id: string;
  extension_dir: string;
  extensions_page_url: string;
  store_url: string | null;
  browsers: BrowserIntegrationStatus[];
}

export interface CliAndSkillStatus {
  cli_installed: boolean;
  cli_path: string;
  cli_in_path: boolean;
  bundled_exe: string;
  skill_installed: boolean;
  skill_paths: string[];
  skill_content: string;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string;
  latest_tag: string;
  update_available: boolean;
  release_url: string;
  download_url: string | null;
  asset_name: string | null;
  asset_sha256: string | null;
  notes: string;
  published_at: string;
}

export interface GenPassParams {
  length?: number;
  symbols?: boolean;
  words?: number;
  separator?: string;
}

export interface UpdateConfigParams {
  warm_ttl_secs?: number;
  max_distinct_domains_in_window?: number;
  backup_before_save?: boolean;
  sync_system_ssh_agent?: boolean;
  clear_ssh_agent_on_lock?: boolean;
  reset_circuit?: boolean;
}

export class DaemonClient {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.token}`,
        ...(init?.headers ?? {})
      }
    });
    if (resp.status === 204) {
      return undefined as T;
    }
    const body = (await resp.json()) as T & { error?: string };
    if (!resp.ok) {
      throw new Error(body.error ?? `HTTP ${resp.status}`);
    }
    return body;
  }

  status(): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/status');
  }

  updateConfig(params: UpdateConfigParams): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/config', {
      method: 'POST',
      body: JSON.stringify(params)
    });
  }

  unlock(
    masterPassword: string | null,
    keyfilePath?: string | null,
    enableQuickUnlock = true,
    readOnly = false
  ): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/unlock', {
      method: 'POST',
      body: JSON.stringify({
        master_password: masterPassword,
        keyfile_path: keyfilePath || null,
        enable_quick_unlock: enableQuickUnlock,
        read_only: readOnly
      })
    });
  }

  quickUnlock(
    slotId: string,
    hardwareSecretHex?: string,
    readOnly = false
  ): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/unlock/quick', {
      method: 'POST',
      body: JSON.stringify({
        slot_id: slotId,
        hardware_secret_hex: hardwareSecretHex ?? null,
        read_only: readOnly
      })
    });
  }

  lock(keepSshKeys?: boolean): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/lock', {
      method: 'POST',
      body: JSON.stringify(
        keepSshKeys === undefined ? {} : { keep_ssh_keys: keepSshKeys }
      )
    });
  }

  clearSshKeys(): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/ssh/clear', { method: 'POST' });
  }

  listLoadedSshEntries(): Promise<LoadedSshEntryDto[]> {
    return this.request<LoadedSshEntryDto[]>('/v1/ssh/loaded');
  }

  getAttachment(uuid: string, name: string): Promise<AttachmentDataDto> {
    return this.request<AttachmentDataDto>(
      `/v1/entries/${encodeURIComponent(uuid)}/attachment?name=${encodeURIComponent(name)}`
    );
  }

  putAttachment(uuid: string, name: string, dataB64: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}/attachment`, {
      method: 'POST',
      body: JSON.stringify({ name, data_b64: dataB64 })
    });
  }

  deleteAttachment(uuid: string, name: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(
      `/v1/entries/${encodeURIComponent(uuid)}/attachment?name=${encodeURIComponent(name)}`,
      { method: 'DELETE' }
    );
  }

  getHistoryAttachment(uuid: string, index: number, name: string): Promise<AttachmentDataDto> {
    return this.request<AttachmentDataDto>(
      `/v1/entries/${encodeURIComponent(uuid)}/history/${index}/attachment?name=${encodeURIComponent(name)}`
    );
  }

  restoreHistory(uuid: string, index: number): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(
      `/v1/entries/${encodeURIComponent(uuid)}/history/${index}/restore`,
      { method: 'POST' }
    );
  }

  deleteHistory(uuid: string, index: number): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(
      `/v1/entries/${encodeURIComponent(uuid)}/history/${index}`,
      { method: 'DELETE' }
    );
  }

  setEntrySshPolicy(uuid: string, policy: EntrySshPolicy): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}/ssh-policy`, {
      method: 'POST',
      body: JSON.stringify(policy)
    });
  }

  loadEntrySshKey(uuid: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}/ssh/load`, {
      method: 'POST'
    });
  }

  unloadEntrySshKey(uuid: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}/ssh/unload`, {
      method: 'POST'
    });
  }

  listGroups(): Promise<GroupNodeDto> {
    return this.request<GroupNodeDto>('/v1/groups');
  }

  createGroup(name: string, parentUuid?: string | null): Promise<GroupNodeDto> {
    return this.request<GroupNodeDto>('/v1/groups', {
      method: 'POST',
      body: JSON.stringify({ name, parent_uuid: parentUuid ?? null })
    });
  }

  listEntries(includeRecycleBin = false, query?: string): Promise<EntrySummaryDto[]> {
    const trimmed = query?.trim();
    const qs = trimmed
      ? `?include_recycle_bin=${includeRecycleBin ? 'true' : 'false'}&q=${encodeURIComponent(trimmed)}`
      : `?include_recycle_bin=${includeRecycleBin ? 'true' : 'false'}`;
    return this.request<EntrySummaryDto[]>(`/v1/entries${qs}`);
  }

  getEntry(uuid: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}`);
  }

  createEntry(input: EntryMutationInput): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>('/v1/entries', {
      method: 'POST',
      body: JSON.stringify(input)
    });
  }

  updateEntry(uuid: string, input: EntryMutationInput): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}`, {
      method: 'PUT',
      body: JSON.stringify(input)
    });
  }

  cloneEntry(uuid: string, title?: string): Promise<EntryDetailDto> {
    return this.request<EntryDetailDto>(`/v1/entries/${encodeURIComponent(uuid)}/clone`, {
      method: 'POST',
      body: JSON.stringify({ title: title ?? null })
    });
  }

  deleteEntry(uuid: string, permanent = false): Promise<void> {
    return this.request<void>(
      `/v1/entries/${encodeURIComponent(uuid)}?permanent=${permanent ? 'true' : 'false'}`,
      { method: 'DELETE' }
    );
  }

  getEntryTotp(uuid: string): Promise<{ code: string; remaining_secs: number }> {
    return this.request<{ code: string; remaining_secs: number }>(
      `/v1/entries/${encodeURIComponent(uuid)}/totp`
    );
  }

  mergeExternal(): Promise<MergeReport> {
    return this.request<MergeReport>('/v1/database/merge', { method: 'POST' });
  }

  syncStatus(): Promise<SyncStatusDto> {
    return this.request<SyncStatusDto>('/v1/sync/status');
  }

  saveSyncConfig(target: SyncTarget): Promise<SyncStatusDto> {
    return this.request<SyncStatusDto>('/v1/sync/config', {
      method: 'POST',
      body: JSON.stringify(target)
    });
  }

  testSyncConnection(target: SyncTarget): Promise<ConnectionProbe> {
    return this.request<ConnectionProbe>('/v1/sync/test', {
      method: 'POST',
      body: JSON.stringify(target)
    });
  }

  runSync(): Promise<RemoteSyncResult> {
    return this.request<RemoteSyncResult>('/v1/sync/run', { method: 'POST' });
  }

  backupStatus(): Promise<BackupStatusDto> {
    return this.request<BackupStatusDto>('/v1/backups/status');
  }

  discoverCloudFolders(): Promise<CloudFolderInfo[]> {
    return this.request<CloudFolderInfo[]>('/v1/cloud/folders');
  }

  saveBackupConfig(targets: BackupTargetConfig[], intervalMins: number): Promise<BackupStatusDto> {
    return this.request<BackupStatusDto>('/v1/backups/config', {
      method: 'POST',
      body: JSON.stringify({ targets, interval_mins: intervalMins })
    });
  }

  runBackup(): Promise<BackupRunReport> {
    return this.request<BackupRunReport>('/v1/backups/run', { method: 'POST' });
  }

  clearQuickUnlock(): Promise<void> {
    return this.request<void>('/v1/bio/quick-clear', { method: 'POST' });
  }

  generatePassword(
    mode: 'password' | 'passphrase',
    params?: GenPassParams
  ): Promise<{ value: string }> {
    return this.request<{ value: string }>('/v1/tools/genpass', {
      method: 'POST',
      body: JSON.stringify(
        mode === 'passphrase'
          ? {
              mode,
              words: params?.words ?? 6,
              separator: params?.separator ?? '-'
            }
          : {
              mode,
              length: params?.length ?? 24,
              symbols: params?.symbols ?? true
            }
      )
    });
  }

  copyConcealed(text: string, clearAfterSecs = 20): Promise<void> {
    return this.request<void>('/v1/tools/clipboard', {
      method: 'POST',
      body: JSON.stringify({ text, clear_after_secs: clearAfterSecs })
    });
  }

  clearClipboard(): Promise<void> {
    return this.request<void>('/v1/tools/clipboard', { method: 'DELETE' });
  }

  biometricDevices(): Promise<DetectedBiometricDevice[]> {
    return this.request<DetectedBiometricDevice[]>('/v1/bio/devices');
  }

  probeBioKey(portPath: string, baudRate?: number): Promise<BioKeyDeviceInfo> {
    return this.request<BioKeyDeviceInfo>('/v1/bio/biokey/probe', {
      method: 'POST',
      body: JSON.stringify({
        port_path: portPath,
        baud_rate: baudRate ?? null
      })
    });
  }

  testBioKeyLed(
    portPath: string,
    baudRate: number | undefined,
    mode: BioKeyLedMode,
    color: BioKeyLedColor,
    speed = 0x80,
    count = 2
  ): Promise<void> {
    return this.request<void>('/v1/bio/biokey/led', {
      method: 'POST',
      body: JSON.stringify({
        port_path: portPath,
        baud_rate: baudRate ?? null,
        mode,
        color,
        speed,
        count
      })
    });
  }

  enrollBioKeyFinger(
    portPath: string,
    baudRate: number | undefined,
    slotId?: number | null
  ): Promise<BioKeyEnrollResult> {
    return this.request<BioKeyEnrollResult>('/v1/bio/biokey/enroll-finger', {
      method: 'POST',
      body: JSON.stringify({
        port_path: portPath,
        baud_rate: baudRate ?? null,
        slot_id: slotId ?? null
      })
    });
  }

  deleteBioKeyFinger(
    portPath: string,
    baudRate: number | undefined,
    slotId: number
  ): Promise<BioKeyDeviceInfo> {
    return this.request<BioKeyDeviceInfo>('/v1/bio/biokey/delete-finger', {
      method: 'POST',
      body: JSON.stringify({
        port_path: portPath,
        baud_rate: baudRate ?? null,
        slot_id: slotId
      })
    });
  }

  bindBioKey(
    portPath?: string | null,
    baudRate?: number,
    label?: string,
    hidSerial?: string | null,
    mode?: BioKeyMode
  ): Promise<BioKeyBindResult> {
    return this.request<BioKeyBindResult>('/v1/bio/biokey/bind', {
      method: 'POST',
      body: JSON.stringify({
        port_path: portPath?.trim() ? portPath.trim() : null,
        baud_rate: baudRate ?? null,
        label: label ?? null,
        hid_serial: hidSerial?.trim() ? hidSerial.trim() : null,
        mode: mode ?? 'auto'
      })
    });
  }

  unlockBioKey(
    slotId: string,
    readOnly = false,
    portPath?: string,
    baudRate?: number,
    signal?: AbortSignal,
    mode?: BioKeyMode,
    hidSerial?: string | null
  ): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/bio/biokey/unlock', {
      method: 'POST',
      signal,
      body: JSON.stringify({
        slot_id: slotId,
        port_path: portPath ?? null,
        baud_rate: baudRate ?? null,
        read_only: readOnly,
        mode: mode ?? null,
        hid_serial: hidSerial?.trim() ? hidSerial.trim() : null
      })
    });
  }

  cancelBioKey(): Promise<void> {
    return this.request<void>('/v1/bio/biokey/cancel', { method: 'POST' });
  }

  bioKeyHidStatus(): Promise<BioKeyHidStatusResponse> {
    return this.request<BioKeyHidStatusResponse>('/v1/bio/biokey/hid/status');
  }

  identifyBioKeyHid(
    serial?: string | null,
    timeoutSecs = 30,
    signal?: AbortSignal
  ): Promise<BioKeyHidIdentifyResponse> {
    return this.request<BioKeyHidIdentifyResponse>('/v1/bio/biokey/hid/identify', {
      method: 'POST',
      signal,
      body: JSON.stringify({
        serial: serial?.trim() ? serial.trim() : null,
        timeout_secs: timeoutSecs
      })
    });
  }

  cliLeases(): Promise<AgentLease[]> {
    return this.request<AgentLease[]>('/v1/cli/leases');
  }

  revokeLease(leaseId: string): Promise<void> {
    return this.request<void>(`/v1/cli/leases/${encodeURIComponent(leaseId)}/revoke`, {
      method: 'POST'
    });
  }

  revokeCallerLeases(caller: string): Promise<{ revoked: number }> {
    return this.request<{ revoked: number }>('/v1/cli/leases/revoke-caller', {
      method: 'POST',
      body: JSON.stringify({ caller })
    });
  }

  pendingApprovals(): Promise<PendingApproval[]> {
    return this.request<PendingApproval[]>('/v1/approvals/pending');
  }

  approvalHistory(): Promise<ApprovalHistoryItem[]> {
    return this.request<ApprovalHistoryItem[]>('/v1/approvals/history');
  }

  decideApproval(requestId: string, input: ApprovalDecisionInput): Promise<{ outcome: string }> {
    return this.request<{ outcome: string }>(
      `/v1/approvals/${encodeURIComponent(requestId)}/decide`,
      {
        method: 'POST',
        body: JSON.stringify(input)
      }
    );
  }

  mintGatewayToken(leaseId: string): Promise<GatewayTokenDto> {
    return this.request<GatewayTokenDto>('/v1/gateway/tokens', {
      method: 'POST',
      body: JSON.stringify({ lease_id: leaseId })
    });
  }

  lanApproverStatus(): Promise<LanApproverStatus> {
    return this.request<LanApproverStatus>('/v1/lan-approver/status');
  }

  enableLanApprover(port?: number): Promise<LanApproverStatus> {
    return this.request<LanApproverStatus>('/v1/lan-approver/enable', {
      method: 'POST',
      body: JSON.stringify(port ? { port } : {})
    });
  }

  disableLanApprover(): Promise<LanApproverStatus> {
    return this.request<LanApproverStatus>('/v1/lan-approver/disable', {
      method: 'POST'
    });
  }

  startLanPairing(): Promise<ActiveLanPairing> {
    return this.request<ActiveLanPairing>('/v1/lan-approver/pair/start', {
      method: 'POST'
    });
  }

  removeLanDevice(deviceId: string): Promise<void> {
    return this.request<void>(`/v1/lan-approver/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE'
    });
  }

  auditEvents(): Promise<AuditEvent[]> {
    return this.request<AuditEvent[]>('/v1/audit');
  }
}
