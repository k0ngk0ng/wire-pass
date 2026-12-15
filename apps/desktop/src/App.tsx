import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AgentHandleSummary,
  AgentLease,
  AuditEvent,
  CompartmentId,
  DaemonClient,
  DaemonStatus,
  DetectedBiometricDevice,
  DeviceKeySlot,
  EntryMeta,
  EntryPayload,
  HardwareFactorSlot
} from './api';

type NavTab = 'vault' | 'biometrics' | 'ai' | 'mobile' | 'import' | 'audit';

interface TauriInvokeWindow {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
}

interface BootstrapResponse {
  mode: 'ready' | 'needs_setup';
  daemon_url: string;
  token: string;
  vault_dir: string;
  default_vault_dir: string;
  secret_key_path: string;
  has_local_secret_key: boolean;
}

interface EmergencyKitDto {
  vault_id: string;
  secret_key_formatted: string;
  qr_svg: string;
}

interface InitVaultResponse {
  daemon_url: string;
  token: string;
  vault_dir: string;
  secret_key_path: string;
  emergency_kit: EmergencyKitDto;
}

function readInitialConnection(): { url: string; token: string } {
  const params = new URLSearchParams(window.location.search);
  return {
    url: params.get('daemon') ?? 'http://127.0.0.1:47891',
    token: params.get('token') ?? ''
  };
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function App() {
  const initial = useMemo(() => readInitialConnection(), []);
  const [daemonUrl, setDaemonUrl] = useState(initial.url);
  const [token, setToken] = useState(initial.token);
  const [tab, setTab] = useState<NavTab>('vault');
  const [compartment, setCompartment] = useState<CompartmentId>('daily');
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [entries, setEntries] = useState<EntryMeta[]>([]);
  const [quickPickEntries, setQuickPickEntries] = useState<EntryMeta[]>([]);
  const [quickPickOpen, setQuickPickOpen] = useState(false);
  const [quickPickQuery, setQuickPickQuery] = useState('');
  const [selected, setSelected] = useState<[EntryMeta, EntryPayload] | null>(null);
  const [bioDevices, setBioDevices] = useState<DetectedBiometricDevice[]>([]);
  const [deviceSlots, setDeviceSlots] = useState<DeviceKeySlot[]>([]);
  const [hardwareSlots, setHardwareSlots] = useState<HardwareFactorSlot[]>([]);
  const [handles, setHandles] = useState<AgentHandleSummary[]>([]);
  const [leases, setLeases] = useState<AgentLease[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [search, setSearch] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [masterPass, setMasterPass] = useState('');
  const [secretKey, setSecretKey] = useState('');

  const [newTitle, setNewTitle] = useState('');
  const [newHandle, setNewHandle] = useState('');
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newUrl, setNewUrl] = useState('');
  const [newAllowedHost, setNewAllowedHost] = useState('');

  const [mobileJson, setMobileJson] = useState('');
  const [kdbxPass, setKdbxPass] = useState('');
  const [kdbxB64, setKdbxB64] = useState('');
  const [kdbxTarget, setKdbxTarget] = useState<CompartmentId>('daily');

  const [needsSetup, setNeedsSetup] = useState(false);
  const [setupVaultDir, setSetupVaultDir] = useState('');
  const [setupDeviceLabel, setSetupDeviceLabel] = useState('my-mac');
  const [setupMasterPass, setSetupMasterPass] = useState('');
  const [createdKit, setCreatedKit] = useState<EmergencyKitDto | null>(null);

  useEffect(() => {
    const tauri = (window as unknown as TauriInvokeWindow).__TAURI_INTERNALS__;
    if (!token && tauri) {
      void tauri
        .invoke<BootstrapResponse>('bootstrap_desktop')
        .then((boot) => {
          setSetupVaultDir(boot.default_vault_dir);
          if (boot.mode === 'ready' && boot.token) {
            setDaemonUrl(boot.daemon_url);
            setToken(boot.token);
            setNeedsSetup(false);
            if (boot.has_local_secret_key) {
              void tauri
                .invoke<string>('read_local_secret_key')
                .then((sk) => setSecretKey(sk))
                .catch(() => {});
            }
          } else {
            setNeedsSetup(true);
          }
        })
        .catch(() => {});
    }
  }, [token]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setQuickPickOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setQuickPickOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const client = useMemo(() => new DaemonClient(daemonUrl, token), [daemonUrl, token]);

  const refreshAll = useCallback(async () => {
    if (!token) {
      return;
    }
    try {
      setErrorMsg(null);
      const st = await client.status();
      setStatus(st);
      const [bios, slots, events] = await Promise.all([
        client.biometricDevices(),
        client.registeredSlots(),
        client.auditEvents()
      ]);
      setBioDevices(bios);
      setDeviceSlots(slots.device_slots);
      setHardwareSlots(slots.hardware_slots);
      setAudit(events);
      if (!st.locked) {
        const [dailyItems, agentItems, agentList, leaseList] = await Promise.all([
          client.listEntries('daily'),
          client.listEntries('agent'),
          client.agentHandles(),
          client.agentLeases()
        ]);
        setQuickPickEntries([...dailyItems, ...agentItems]);
        if (compartment === 'daily') {
          setEntries(dailyItems);
        } else if (compartment === 'agent') {
          setEntries(agentItems);
        }
        setHandles(agentList);
        setLeases(leaseList);
      } else {
        setEntries([]);
        setQuickPickEntries([]);
        setSelected(null);
        setHandles([]);
        setLeases([]);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Connection error');
    }
  }, [client, compartment, token]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) {
      return entries;
    }
    return entries.filter(
      (e) => e.title.toLowerCase().includes(q) || e.handle.toLowerCase().includes(q)
    );
  }, [entries, search]);

  const quickPickMatches = useMemo(() => {
    const q = quickPickQuery.trim().toLowerCase();
    if (!q) {
      return quickPickEntries.slice(0, 8);
    }
    return quickPickEntries
      .filter((e) => e.title.toLowerCase().includes(q) || e.handle.toLowerCase().includes(q))
      .slice(0, 8);
  }, [quickPickEntries, quickPickQuery]);

  async function handleUnlock() {
    try {
      setErrorMsg(null);
      await client.unlock(masterPass, secretKey);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unlock failed');
    }
  }

  async function handleLock() {
    try {
      await client.lock();
      setSelected(null);
      setMasterPass('');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Lock failed');
    }
  }

  async function handleLoadCriticalIndex() {
    try {
      setErrorMsg(null);
      const list = await client.listCriticalJit(masterPass, secretKey);
      setEntries(list);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Critical auth failed');
    }
  }

  async function handleSelectEntry(meta: EntryMeta) {
    try {
      setErrorMsg(null);
      const detail =
        meta.compartment === 'critical'
          ? await client.getCriticalJit(meta.id, masterPass, secretKey)
          : await client.getEntry(meta.compartment, meta.id);
      setSelected(detail);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Decrypt failed');
    }
  }

  async function handleCopySecret(secret: string | null) {
    if (!secret) {
      return;
    }
    try {
      await client.copyConcealed(secret, 20);
      setNotice('Copied · auto-clears in 20s');
      setTimeout(() => setNotice(null), 3000);
    } catch {
      await navigator.clipboard.writeText(secret);
      setNotice('Copied');
      setTimeout(() => setNotice(null), 2000);
    }
  }

  async function handleQuickPickCopy(meta: EntryMeta) {
    const [, payload] = await client.getEntry(meta.compartment, meta.id);
    await handleCopySecret(payload.password);
    setQuickPickOpen(false);
    setQuickPickQuery('');
  }

  async function handleGenPass(mode: 'password' | 'passphrase') {
    try {
      const res = await client.generatePassword(mode);
      setNewPass(res.value);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Generator failed');
    }
  }

  async function handleAddEntry() {
    if (!newTitle.trim() || !newHandle.trim()) {
      return;
    }
    try {
      setErrorMsg(null);
      await client.createEntry({
        compartment,
        kind: compartment === 'agent' ? 'api_token' : 'login',
        title: newTitle.trim(),
        handle: newHandle.trim(),
        tags: [],
        tier: compartment === 'critical' ? 'hardware_only' : 'standard',
        username: newUser.trim() || null,
        password: newPass || null,
        totp_secret: null,
        urls: newUrl.trim() ? [newUrl.trim()] : [],
        notes: null,
        ai_policy: {
          allow_run_inject: compartment === 'agent',
          allow_proxy_inject: compartment === 'agent' && newAllowedHost.trim().length > 0,
          allow_plaintext_read: false,
          allowed_hosts: newAllowedHost.trim() ? [newAllowedHost.trim()] : [],
          inject_header: newAllowedHost.trim() ? 'Authorization: Bearer {{secret}}' : null,
          allowed_commands: []
        }
      });
      setNewTitle('');
      setNewHandle('');
      setNewUser('');
      setNewPass('');
      setNewUrl('');
      setNewAllowedHost('');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Create failed');
    }
  }

  async function handleDeleteSelected() {
    if (!selected) {
      return;
    }
    try {
      await client.deleteEntry(selected[0].compartment, selected[0].id);
      setSelected(null);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Delete failed');
    }
  }

  async function handleEnrollMobile() {
    try {
      setErrorMsg(null);
      const parsed = JSON.parse(mobileJson) as Record<string, unknown>;
      await client.enrollMobile(masterPass, secretKey, parsed);
      setMobileJson('');
      setNotice('Mobile device enrolled (Daily only)');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Enrollment failed');
    }
  }

  async function handleRevokeMobile(deviceId: string) {
    try {
      setErrorMsg(null);
      await client.revokeMobile(deviceId, masterPass, secretKey);
      setNotice('Device revoked · Daily keys rotated');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Revoke failed');
    }
  }

  async function handleImportKdbx() {
    if (!kdbxB64 || !kdbxPass) {
      return;
    }
    try {
      setErrorMsg(null);
      const res = await client.importKdbx(kdbxB64, kdbxPass, kdbxTarget);
      setNotice(`Imported ${res.imported} entries into ${kdbxTarget}`);
      setKdbxPass('');
      setKdbxB64('');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'KDBX import failed');
    }
  }

  async function handleCreateDesktopVault() {
    const tauri = (window as unknown as TauriInvokeWindow).__TAURI_INTERNALS__;
    if (!tauri) {
      return;
    }
    try {
      setErrorMsg(null);
      const res = await tauri.invoke<InitVaultResponse>('init_and_start_vault', {
        vaultDir: setupVaultDir,
        masterPassword: setupMasterPass,
        deviceLabel: setupDeviceLabel
      });
      setDaemonUrl(res.daemon_url);
      setToken(res.token);
      setSecretKey(res.emergency_kit.secret_key_formatted);
      setCreatedKit(res.emergency_kit);
      setSetupMasterPass('');
      setNeedsSetup(false);
    } catch (err) {
      setErrorMsg(typeof err === 'string' ? err : err instanceof Error ? err.message : 'Init failed');
    }
  }

  async function handleOpenDesktopVault() {
    const tauri = (window as unknown as TauriInvokeWindow).__TAURI_INTERNALS__;
    if (!tauri) {
      return;
    }
    try {
      setErrorMsg(null);
      const res = await tauri.invoke<BootstrapResponse>('open_and_start_vault', {
        vaultDir: setupVaultDir
      });
      setDaemonUrl(res.daemon_url);
      setToken(res.token);
      setNeedsSetup(false);
    } catch (err) {
      setErrorMsg(typeof err === 'string' ? err : err instanceof Error ? err.message : 'Open failed');
    }
  }

  return (
    <div className="app-frame">
      <aside className="rail" aria-label="Primary navigation">
        <div className="brand-mark">WP</div>
        <nav className="rail-nav">
          {(['vault', 'biometrics', 'ai', 'mobile', 'import', 'audit'] as const).map((item) => (
            <button
              key={item}
              type="button"
              className={`rail-btn ${tab === item ? 'active' : ''}`}
              onClick={() => setTab(item)}
              aria-current={tab === item ? 'page' : undefined}
            >
              {item.toUpperCase()}
            </button>
          ))}
        </nav>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="conn-group">
            <input
              className="input mono compact"
              value={daemonUrl}
              onChange={(e) => setDaemonUrl(e.target.value)}
              aria-label="Daemon URL"
            />
            <input
              className="input mono compact"
              type="password"
              placeholder="Bearer token"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              aria-label="Daemon bearer token"
            />
            <button type="button" className="btn ghost" onClick={() => void refreshAll()}>
              Sync
            </button>
            <button
              type="button"
              className="btn ghost"
              onClick={() => setQuickPickOpen(true)}
              aria-label="Open Quick Pick"
            >
              ⌘K
            </button>
          </div>
          <div className="status-group">
            {notice && <span className="badge ok">{notice}</span>}
            <span className={`badge ${status && !status.locked ? 'ok' : 'locked'}`}>
              {status ? (status.locked ? 'LOCKED' : 'WARM') : 'OFFLINE'}
            </span>
            {status?.circuit_tripped && <span className="badge danger">CIRCUIT TRIPPED</span>}
            {status && !status.locked && (
              <button type="button" className="btn danger-ghost" onClick={() => void handleLock()}>
                Lock
              </button>
            )}
          </div>
        </header>

        {errorMsg && (
          <div className="alert" role="alert">
            {errorMsg}
          </div>
        )}

        {needsSetup && (
          <section className="unlock-card" aria-label="Vault Setup">
            <h2>Initialize OneDrive Vault</h2>
            <div className="form-grid">
              <input
                className="input mono"
                placeholder="OneDrive Vault Directory"
                value={setupVaultDir}
                onChange={(e) => setSetupVaultDir(e.target.value)}
                aria-label="OneDrive vault directory"
              />
              <input
                className="input"
                placeholder="Device Name"
                value={setupDeviceLabel}
                onChange={(e) => setSetupDeviceLabel(e.target.value)}
                aria-label="Device name"
              />
              <input
                className="input"
                type="password"
                placeholder="Master Password (min 8 chars)"
                value={setupMasterPass}
                onChange={(e) => setSetupMasterPass(e.target.value)}
                aria-label="New master password"
              />
              <div className="pill-row">
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => void handleCreateDesktopVault()}
                >
                  Create Vault
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => void handleOpenDesktopVault()}
                >
                  Open Existing
                </button>
              </div>
            </div>
          </section>
        )}

        {createdKit && (
          <section className="panel" aria-label="Emergency Kit">
            <div className="detail-head">
              <h2>Emergency Kit</h2>
              <button type="button" className="btn ghost" onClick={() => setCreatedKit(null)}>
                Dismiss
              </button>
            </div>
            <div className="kv-grid">
              <span className="kv-k">Vault ID</span>
              <span className="mono">{createdKit.vault_id}</span>
              <span className="kv-k">Secret Key</span>
              <span className="mono secret-pill">{createdKit.secret_key_formatted}</span>
            </div>
            <img
              alt="Emergency Kit QR"
              width={180}
              height={180}
              src={`data:image/svg+xml;utf8,${encodeURIComponent(createdKit.qr_svg)}`}
            />
          </section>
        )}

        {quickPickOpen && (
          <div className="modal-backdrop" onClick={() => setQuickPickOpen(false)}>
            <div className="quick-pick" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Quick Pick">
              <input
                autoFocus
                className="input mono"
                placeholder="Quick Pick · Enter to copy concealed"
                value={quickPickQuery}
                onChange={(e) => setQuickPickQuery(e.target.value)}
                onKeyDown={(e) => {
                  const first = quickPickMatches[0];
                  if (e.key === 'Enter' && first) {
                    void handleQuickPickCopy(first);
                  }
                }}
              />
              <div className="entry-list">
                {quickPickMatches.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className="entry-row"
                    onClick={() => void handleQuickPickCopy(item)}
                  >
                    <span className="entry-title">{item.title}</span>
                    <span className="entry-handle mono">{item.handle}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {status?.locked && tab === 'vault' && (
          <section className="unlock-card" aria-label="Unlock vault">
            <h2>Unlock</h2>
            <div className="form-grid">
              <input
                className="input"
                type="password"
                placeholder="Master Password"
                value={masterPass}
                onChange={(e) => setMasterPass(e.target.value)}
                aria-label="Master Password"
              />
              <input
                className="input mono"
                type="password"
                placeholder="WP-XXXXX-XXXXX..."
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                aria-label="Local Secret Key"
              />
              <button type="button" className="btn primary" onClick={() => void handleUnlock()}>
                Unlock Warm
              </button>
            </div>
          </section>
        )}

        {tab === 'vault' && status && !status.locked && (
          <section className="vault-layout">
            <div className="panel">
              <div className="compartment-bar" role="tablist" aria-label="Compartments">
                {(['daily', 'agent', 'critical'] as const).map((c) => (
                  <button
                    key={c}
                    type="button"
                    role="tab"
                    aria-selected={compartment === c}
                    className={`seg-btn ${compartment === c ? 'active' : ''} comp-${c}`}
                    onClick={() => {
                      setCompartment(c);
                      setSelected(null);
                      if (c === 'critical') {
                        setEntries([]);
                      }
                    }}
                  >
                    {c.toUpperCase()}
                  </button>
                ))}
              </div>
              {compartment === 'critical' && (
                <div className="pill-row">
                  <button
                    type="button"
                    className="btn ghost"
                    onClick={() => void handleLoadCriticalIndex()}
                  >
                    JIT Verify Critical
                  </button>
                </div>
              )}
              <input
                className="input"
                placeholder="Filter entries..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Filter entries"
              />
              <div className="entry-list">
                {filteredEntries.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`entry-row ${selected?.[0].id === item.id ? 'selected' : ''}`}
                    onClick={() => void handleSelectEntry(item)}
                  >
                    <span className="entry-title">{item.title}</span>
                    <span className="entry-handle mono">{item.handle}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="panel">
              {selected ? (
                <div className="detail-card">
                  <div className="detail-head">
                    <h3>{selected[0].title}</h3>
                    <div className="pill-row">
                      <span className="badge ok">{selected[0].tier}</span>
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => void handleCopySecret(selected[1].password)}
                      >
                        Copy 20s
                      </button>
                      <button
                        type="button"
                        className="btn danger-ghost"
                        onClick={() => void handleDeleteSelected()}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                  <div className="kv-grid">
                    <span className="kv-k">Handle</span>
                    <span className="mono">{selected[0].handle}</span>
                    <span className="kv-k">User</span>
                    <span className="mono">{selected[1].username ?? '-'}</span>
                    <span className="kv-k">Secret</span>
                    <span className="mono secret-pill">{selected[1].password ?? '-'}</span>
                    <span className="kv-k">Hosts</span>
                    <span className="mono">
                      {selected[1].ai_policy.allowed_hosts.join(', ') || '-'}
                    </span>
                  </div>
                </div>
              ) : (
                <div className="form-grid">
                  <h3>New Entry ({compartment})</h3>
                  <input
                    className="input"
                    placeholder="Title"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    aria-label="Entry title"
                  />
                  <input
                    className="input mono"
                    placeholder={`vault://${compartment}/name`}
                    value={newHandle}
                    onChange={(e) => setNewHandle(e.target.value)}
                    aria-label="Entry handle"
                  />
                  <input
                    className="input"
                    placeholder="Username"
                    value={newUser}
                    onChange={(e) => setNewUser(e.target.value)}
                    aria-label="Username"
                  />
                  <div className="pill-row">
                    <input
                      className="input mono"
                      type="password"
                      placeholder="Password / Token"
                      value={newPass}
                      onChange={(e) => setNewPass(e.target.value)}
                      aria-label="Password or token"
                    />
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() => void handleGenPass('password')}
                    >
                      Rand
                    </button>
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() => void handleGenPass('passphrase')}
                    >
                      Words
                    </button>
                  </div>
                  <input
                    className="input mono"
                    placeholder="https://example.com"
                    value={newUrl}
                    onChange={(e) => setNewUrl(e.target.value)}
                    aria-label="Origin URL"
                  />
                  {compartment === 'agent' && (
                    <input
                      className="input mono"
                      placeholder="Allowed proxy host (e.g. api.github.com)"
                      value={newAllowedHost}
                      onChange={(e) => setNewAllowedHost(e.target.value)}
                      aria-label="Allowed proxy host"
                    />
                  )}
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => void handleAddEntry()}
                  >
                    Save
                  </button>
                </div>
              )}
            </div>
          </section>
        )}

        {tab === 'biometrics' && (
          <section className="vault-layout" aria-label="Biometric hardware">
            <div className="panel">
              <div className="detail-head">
                <h2>Detected Hardware</h2>
                <button type="button" className="btn ghost" onClick={() => void refreshAll()}>
                  Rescan USB / HID
                </button>
              </div>
              <div className="card-list">
                {bioDevices.map((dev) => (
                  <div key={dev.id} className="device-card">
                    <div>
                      <div className="entry-title">{dev.name}</div>
                      <div className="entry-handle mono">
                        {dev.driver} · {dev.path}
                      </div>
                    </div>
                    <div className="pill-row">
                      <span className="badge ok">
                        {dev.trust_boundary === 'hardware_crypto_bound' ? 'CRYPTO' : 'GATE'}
                      </span>
                      {dev.supports_hmac_secret && <span className="badge">HMAC-SECRET</span>}
                      {dev.supports_on_chip_enroll && <span className="badge">ON-CHIP</span>}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="panel">
              <h2>Enrolled Hardware Slots</h2>
              <div className="card-list">
                {hardwareSlots.map((slot) => (
                  <div key={slot.slot_id} className="device-card">
                    <div>
                      <div className="entry-title">{slot.label}</div>
                      <div className="entry-handle mono">
                        {slot.slot_id} · {slot.provider}
                      </div>
                    </div>
                    <span className="badge ok">ACTIVE</span>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === 'ai' && (
          <section className="vault-layout" aria-label="AI Secret Broker">
            <div className="panel">
              <h2>Agent Handles</h2>
              <div className="card-list">
                {handles.map((h) => (
                  <div key={h.handle} className="device-card">
                    <div>
                      <div className="entry-title">{h.title}</div>
                      <div className="entry-handle mono">{h.handle}</div>
                    </div>
                    <div className="pill-row">
                      {h.allow_run_inject && <span className="badge">RUN</span>}
                      {h.allow_proxy_inject && <span className="badge ok">PROXY</span>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div className="panel">
              <h2>Active Leases</h2>
              <div className="card-list">
                {leases.map((lease) => (
                  <div key={lease.lease_id} className="device-card">
                    <div>
                      <div className="entry-title">{lease.caller}</div>
                      <div className="entry-handle mono">
                        {lease.allowed_handles.join(', ')} · {lease.remaining_uses} left
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn danger-ghost"
                      onClick={() => void client.revokeLease(lease.lease_id).then(refreshAll)}
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === 'mobile' && (
          <section className="vault-layout" aria-label="Zero-masterpass mobile enrollment">
            <div className="panel form-grid">
              <h2>Enroll Mobile (Daily Only)</h2>
              <input
                className="input"
                type="password"
                placeholder="Master Password"
                value={masterPass}
                onChange={(e) => setMasterPass(e.target.value)}
                aria-label="Master Password for enrollment"
              />
              <input
                className="input mono"
                type="password"
                placeholder="Local Secret Key"
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                aria-label="Secret Key for enrollment"
              />
              <textarea
                className="input mono area"
                placeholder="MobileEnrollmentRequest QR JSON"
                value={mobileJson}
                onChange={(e) => setMobileJson(e.target.value)}
                aria-label="Mobile enrollment payload"
              />
              <button
                type="button"
                className="btn primary"
                onClick={() => void handleEnrollMobile()}
              >
                Authorize Daily Slot
              </button>
            </div>
            <div className="panel">
              <h2>Enrolled Devices</h2>
              <div className="card-list">
                {deviceSlots.map((slot) => (
                  <div key={slot.device_id} className="device-card">
                    <div>
                      <div className="entry-title">{slot.label}</div>
                      <div className="entry-handle mono">
                        {slot.kind} · {slot.allowed_compartments.join(',')}
                      </div>
                    </div>
                    {slot.revoked ? (
                      <span className="badge danger">REVOKED</span>
                    ) : (
                      <button
                        type="button"
                        className="btn danger-ghost"
                        onClick={() => void handleRevokeMobile(slot.device_id)}
                      >
                        Revoke & Rotate
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === 'import' && (
          <section className="panel form-grid" aria-label="Import KeePassXC KDBX">
            <h2>Import KeePassXC (.kdbx 3.1 / 4.0)</h2>
            <input
              type="file"
              accept=".kdbx"
              aria-label="Select KDBX file"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  void file.arrayBuffer().then((buf) => setKdbxB64(arrayBufferToBase64(buf)));
                }
              }}
            />
            <input
              className="input"
              type="password"
              placeholder="KDBX Master Password"
              value={kdbxPass}
              onChange={(e) => setKdbxPass(e.target.value)}
              aria-label="KDBX Master Password"
            />
            <div className="compartment-bar">
              {(['daily', 'agent', 'critical'] as const).map((c) => (
                <button
                  key={c}
                  type="button"
                  className={`seg-btn ${kdbxTarget === c ? 'active' : ''} comp-${c}`}
                  onClick={() => setKdbxTarget(c)}
                >
                  {c.toUpperCase()}
                </button>
              ))}
            </div>
            <button type="button" className="btn primary" onClick={() => void handleImportKdbx()}>
              Import KDBX
            </button>
          </section>
        )}

        {tab === 'audit' && (
          <section className="panel" aria-label="Hash-chained audit log">
            <h2>Audit Trail</h2>
            <div className="card-list">
              {audit.map((ev) => (
                <div key={ev.seq} className="device-card">
                  <div>
                    <div className="entry-title">
                      #{ev.seq} {ev.action} · {ev.target}
                    </div>
                    <div className="entry-handle mono">
                      {ev.actor} · {ev.timestamp} · {ev.entry_hash.slice(0, 16)}
                    </div>
                  </div>
                  <span className={`badge ${ev.outcome === 'ok' ? 'ok' : 'danger'}`}>
                    {ev.outcome.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
