import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AgentHandleSummary,
  AgentLease,
  AuditEvent,
  CompartmentId,
  DaemonClient,
  DaemonStatus,
  DetectedBiometricDevice,
  EntryMeta,
  EntryPayload
} from './api';

type NavTab = 'vault' | 'biometrics' | 'ai' | 'mobile' | 'audit';

function readInitialConnection(): { url: string; token: string } {
  const params = new URLSearchParams(window.location.search);
  return {
    url: params.get('daemon') ?? 'http://127.0.0.1:47891',
    token: params.get('token') ?? ''
  };
}

export function App() {
  const initial = useMemo(() => readInitialConnection(), []);
  const [daemonUrl, setDaemonUrl] = useState(initial.url);
  const [token, setToken] = useState(initial.token);
  const [tab, setTab] = useState<NavTab>('vault');
  const [compartment, setCompartment] = useState<CompartmentId>('daily');
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [entries, setEntries] = useState<EntryMeta[]>([]);
  const [selected, setSelected] = useState<[EntryMeta, EntryPayload] | null>(null);
  const [bioDevices, setBioDevices] = useState<DetectedBiometricDevice[]>([]);
  const [handles, setHandles] = useState<AgentHandleSummary[]>([]);
  const [leases, setLeases] = useState<AgentLease[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [search, setSearch] = useState('');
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
  const [mobileResult, setMobileResult] = useState<string | null>(null);

  const client = useMemo(() => new DaemonClient(daemonUrl, token), [daemonUrl, token]);

  const refreshAll = useCallback(async () => {
    if (!token) {
      return;
    }
    try {
      setErrorMsg(null);
      const st = await client.status();
      setStatus(st);
      const [bios, events] = await Promise.all([client.biometricDevices(), client.auditEvents()]);
      setBioDevices(bios);
      setAudit(events);
      if (!st.locked) {
        const [itemList, agentList, leaseList] = await Promise.all([
          compartment === 'critical' ? Promise.resolve([]) : client.listEntries(compartment),
          client.agentHandles(),
          client.agentLeases()
        ]);
        setEntries(itemList);
        setHandles(agentList);
        setLeases(leaseList);
      } else {
        setEntries([]);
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

  async function handleUnlock() {
    try {
      setErrorMsg(null);
      await client.unlock(masterPass, secretKey);
      setMasterPass('');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unlock failed');
    }
  }

  async function handleLock() {
    try {
      await client.lock();
      setSelected(null);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Lock failed');
    }
  }

  async function handleSelectEntry(meta: EntryMeta) {
    try {
      setErrorMsg(null);
      const detail = await client.getEntry(meta.compartment, meta.id);
      setSelected(detail);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Decrypt failed');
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

  async function handleEnrollMobile() {
    try {
      setErrorMsg(null);
      const parsed = JSON.parse(mobileJson) as Record<string, unknown>;
      const res = await client.enrollMobile(masterPass, secretKey, parsed);
      setMobileResult(JSON.stringify(res, null, 2));
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Enrollment failed');
    }
  }

  return (
    <div className="app-frame">
      <aside className="rail" aria-label="Primary navigation">
        <div className="brand-mark">WP</div>
        <nav className="rail-nav">
          {(['vault', 'biometrics', 'ai', 'mobile', 'audit'] as const).map((item) => (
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
          </div>
          <div className="status-group">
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
                    }}
                  >
                    {c.toUpperCase()}
                  </button>
                ))}
              </div>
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
                    <span className="badge ok">{selected[0].tier}</span>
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
                  <input
                    className="input"
                    type="password"
                    placeholder="Password / Token"
                    value={newPass}
                    onChange={(e) => setNewPass(e.target.value)}
                    aria-label="Password or token"
                  />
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
          <section className="panel" aria-label="Biometric hardware">
            <div className="detail-head">
              <h2>Biometric & External Fingerprint Devices</h2>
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
          <section className="panel form-grid" aria-label="Zero-masterpass mobile enrollment">
            <h2>Enroll Mobile Device (Daily Only)</h2>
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
              placeholder="Paste MobileEnrollmentRequest QR JSON"
              value={mobileJson}
              onChange={(e) => setMobileJson(e.target.value)}
              aria-label="Mobile enrollment payload"
            />
            <button type="button" className="btn primary" onClick={() => void handleEnrollMobile()}>
              Authorize Daily Slot
            </button>
            {mobileResult && <pre className="code-box mono">{mobileResult}</pre>}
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
