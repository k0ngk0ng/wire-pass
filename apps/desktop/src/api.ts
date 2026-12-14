export type CompartmentId = 'daily' | 'agent' | 'critical';

export interface DaemonStatus {
  locked: boolean;
  unlocked_compartments: CompartmentId[];
  circuit_tripped: boolean;
  active_leases: number;
  audit_entries: number;
  vault_dir: string;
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

  getEntry(compartment: CompartmentId, id: string): Promise<[EntryMeta, EntryPayload]> {
    return this.request<[EntryMeta, EntryPayload]>(`/v1/entries/${compartment}/${id}`);
  }

  createEntry(payload: Record<string, unknown>): Promise<EntryMeta> {
    return this.request<EntryMeta>('/v1/entries', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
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
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/v1/devices/enroll', {
      method: 'POST',
      body: JSON.stringify({
        master_password: masterPassword,
        secret_key: secretKey,
        enrollment
      })
    });
  }

  auditEvents(): Promise<AuditEvent[]> {
    return this.request<AuditEvent[]>('/v1/audit');
  }
}
