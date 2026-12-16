export type CompartmentId = 'daily' | 'agent' | 'critical';

export interface DaemonStatus {
  locked: boolean;
  unlocked_compartments: CompartmentId[];
  circuit_tripped: boolean;
  active_leases: number;
  audit_entries: number;
  vault_dir: string;
  warm_ttl_secs?: number;
  max_distinct_domains_in_window?: number;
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
  reset_circuit?: boolean;
}

export interface EntryMeta {
  id: string;
  compartment: CompartmentId;
  kind: string;
  title: string;
  handle: string;
  tags: string[];
  tier: string;
  revision: number;
  updated_at: string;
}

export interface EntryPayload {
  username: string | null;
  password: string | null;
  totp_secret: string | null;
  urls: string[];
  notes: string | null;
  ssh_private_key: string | null;
  ai_policy: {
    allow_run_inject: boolean;
    allow_proxy_inject: boolean;
    allowed_hosts: string[];
    inject_header: string | null;
    allowed_commands: string[];
  };
}

export interface DetectedBiometricDevice {
  id: string;
  name: string;
  vendor_id: number | null;
  product_id: number | null;
  path: string;
  transport: string;
  trust_boundary: string;
  driver: string;
  platform: string;
  supports_hmac_secret: boolean;
  supports_on_chip_enroll: boolean;
}

export interface DeviceKeySlot {
  device_id: string;
  label: string;
  kind: string;
  allowed_compartments: CompartmentId[];
  created_at: string;
  revoked: boolean;
}

export interface HardwareFactorSlot {
  slot_id: string;
  label: string;
  provider: string;
  created_at: string;
}

export interface RegisteredSlotsResponse {
  device_slots: DeviceKeySlot[];
  hardware_slots: HardwareFactorSlot[];
}

export interface AgentHandleSummary {
  handle: string;
  title: string;
  compartment: CompartmentId;
  allow_run_inject: boolean;
  allow_proxy_inject: boolean;
  allowed_hosts: string[];
}

export interface AgentLease {
  lease_id: string;
  caller: string;
  allowed_handles: string[];
  expires_at: string;
  remaining_uses: number;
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

  unlock(masterPassword: string, secretKey: string): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/unlock', {
      method: 'POST',
      body: JSON.stringify({
        master_password: masterPassword,
        secret_key: secretKey
      })
    });
  }

  lock(): Promise<DaemonStatus> {
    return this.request<DaemonStatus>('/v1/lock', { method: 'POST' });
  }

  listEntries(compartment: CompartmentId): Promise<EntryMeta[]> {
    return this.request<EntryMeta[]>(`/v1/entries/${compartment}`);
  }

  listCriticalJit(masterPassword: string, secretKey: string): Promise<EntryMeta[]> {
    return this.request<EntryMeta[]>('/v1/entries/critical/list', {
      method: 'POST',
      body: JSON.stringify({ master_password: masterPassword, secret_key: secretKey })
    });
  }

  getEntry(compartment: CompartmentId, id: string): Promise<[EntryMeta, EntryPayload]> {
    return this.request<[EntryMeta, EntryPayload]>(`/v1/entries/${compartment}/${id}`);
  }

  getCriticalJit(
    id: string,
    masterPassword: string,
    secretKey: string
  ): Promise<[EntryMeta, EntryPayload]> {
    return this.request<[EntryMeta, EntryPayload]>(`/v1/entries/critical/${id}/jit`, {
      method: 'POST',
      body: JSON.stringify({ master_password: masterPassword, secret_key: secretKey })
    });
  }

  deleteEntry(compartment: CompartmentId, id: string): Promise<void> {
    return this.request<void>(`/v1/entries/${compartment}/${id}`, { method: 'DELETE' });
  }

  createEntry(payload: Record<string, unknown>): Promise<EntryMeta> {
    return this.request<EntryMeta>('/v1/entries', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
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

  importKdbx(
    kdbxB64: string,
    kdbxPassword: string,
    compartment: CompartmentId,
    keyfileB64?: string
  ): Promise<{ imported: number }> {
    return this.request<{ imported: number }>('/v1/import/kdbx', {
      method: 'POST',
      body: JSON.stringify({
        kdbx_b64: kdbxB64,
        kdbx_password: kdbxPassword,
        keyfile_b64: keyfileB64 ?? null,
        compartment
      })
    });
  }

  registeredSlots(): Promise<RegisteredSlotsResponse> {
    return this.request<RegisteredSlotsResponse>('/v1/devices');
  }

  biometricDevices(): Promise<DetectedBiometricDevice[]> {
    return this.request<DetectedBiometricDevice[]>('/v1/bio/devices');
  }

  agentHandles(): Promise<AgentHandleSummary[]> {
    return this.request<AgentHandleSummary[]>('/v1/agent/handles');
  }

  agentLeases(): Promise<AgentLease[]> {
    return this.request<AgentLease[]>('/v1/agent/leases');
  }

  revokeLease(leaseId: string): Promise<void> {
    return this.request<void>(`/v1/agent/leases/${encodeURIComponent(leaseId)}/revoke`, {
      method: 'POST'
    });
  }

  enrollMobile(
    masterPassword: string,
    secretKey: string,
    enrollment: Record<string, unknown>
  ): Promise<DeviceKeySlot> {
    return this.request<DeviceKeySlot>('/v1/devices/enroll', {
      method: 'POST',
      body: JSON.stringify({
        master_password: masterPassword,
        secret_key: secretKey,
        enrollment
      })
    });
  }

  revokeMobile(deviceId: string, masterPassword: string, secretKey: string): Promise<void> {
    return this.request<void>(`/v1/devices/${encodeURIComponent(deviceId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ master_password: masterPassword, secret_key: secretKey })
    });
  }

  auditEvents(): Promise<AuditEvent[]> {
    return this.request<AuditEvent[]>('/v1/audit');
  }
}
