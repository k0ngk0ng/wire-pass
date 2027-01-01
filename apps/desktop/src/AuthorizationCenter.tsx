import { useEffect, useState } from 'react';
import {
  ActiveLanPairing,
  AgentLease,
  ApprovalDecisionKind,
  ApprovalHistoryItem,
  DaemonClient,
  LanApproverStatus,
  PendingApproval
} from './api';
import { BotIcon, CheckIcon, CopyIcon, PhoneIcon, RefreshIcon, ShieldIcon, XIcon } from './icons';
import { type AppLocale } from './locale';

function formatDateTime(value: string, locale: AppLocale): string {
  const dt = new Date(value);
  if (Number.isNaN(dt.getTime())) return value;
  return dt.toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-US');
}

interface AuthorizationCenterProps {
  client: DaemonClient;
  daemonUrl: string;
  locale: AppLocale;
  pending: PendingApproval[];
  leases: AgentLease[];
  history: ApprovalHistoryItem[];
  lanStatus: LanApproverStatus | null;
  onLanStatusChange: (next: LanApproverStatus) => void;
  onRefresh: () => Promise<void>;
  onCopy: (text: string, label?: string) => Promise<void>;
  onNotify: (msg: string) => void;
}

type AuthTab = 'pending' | 'leases' | 'history';

export function AuthorizationCenter({
  client,
  daemonUrl,
  locale,
  pending,
  leases,
  history,
  lanStatus,
  onLanStatusChange,
  onRefresh,
  onCopy,
  onNotify
}: AuthorizationCenterProps) {
  const t = (zh: string, en: string) => (locale === 'zh' ? zh : en);
  const [tab, setTab] = useState<AuthTab>(pending.length > 0 ? 'pending' : 'leases');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [leaseTtlMap, setLeaseTtlMap] = useState<Record<string, number>>({});
  const [leaseUsesMap, setLeaseUsesMap] = useState<Record<string, number>>({});
  const [lanBusy, setLanBusy] = useState(false);
  const [portInput, setPortInput] = useState('47892');
  const [pairing, setPairing] = useState<ActiveLanPairing | null>(lanStatus?.active_pairing ?? null);

  useEffect(() => {
    if (pending.length > 0) {
      setTab('pending');
    }
  }, [pending.length]);

  useEffect(() => {
    setPairing(lanStatus?.active_pairing ?? null);
    const activePort = lanStatus?.listen_addr?.split(':').pop();
    if (activePort && /^\d+$/.test(activePort)) {
      setPortInput(activePort);
    }
  }, [lanStatus]);

  async function handleDecide(item: PendingApproval, decision: ApprovalDecisionKind) {
    setBusyId(item.request_id);
    try {
      const ttl = leaseTtlMap[item.request_id] ?? 300;
      const uses = leaseUsesMap[item.request_id] ?? 3;
      await client.decideApproval(item.request_id, {
        decision,
        version: item.version,
        challenge_nonce: item.challenge_nonce,
        ttl_secs: decision === 'approve_lease' ? ttl : null,
        max_uses: decision === 'approve_lease' ? uses : null,
        allowed_methods: decision === 'approve_lease' && item.method ? [item.method] : null,
        allowed_path_prefixes: decision === 'approve_lease' && item.path ? [item.path] : null,
        approver_device: 'desktop'
      });
      await onRefresh();
      onNotify(
        decision === 'deny'
          ? t('已拒绝授权申请', 'Approval denied')
          : decision === 'approve_lease'
            ? t('已按租约批准', 'Approved with lease')
            : t('已批准本次调用', 'Approved once')
      );
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleMintGateway(lease: AgentLease) {
    setBusyId(lease.lease_id);
    try {
      const dto = await client.mintGatewayToken(lease.lease_id);
      const entryRef = dto.allowed_entry_uuids[0] ?? lease.allowed_entries[0] ?? '';
      const base = `${daemonUrl.replace(/\/+$/, '')}/v1/gw/${encodeURIComponent(entryRef)}`;
      await onCopy(
        `BASE_URL=${base}\nAPI_KEY=${dto.gateway_token}`,
        t('已复制网关地址与短期令牌', 'Copied gateway URL & token')
      );
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleLan() {
    if (lanBusy) {
      return;
    }
    setLanBusy(true);
    try {
      if (lanStatus?.enabled) {
        const next = await client.disableLanApprover();
        onLanStatusChange(next);
        setPairing(null);
        onNotify(t('已关闭手机审批', 'Mobile approver disabled'));
      } else {
        const parsedPort = Number.parseInt(portInput.trim(), 10);
        const targetPort =
          Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535
            ? parsedPort
            : undefined;
        const next = await client.enableLanApprover(targetPort);
        onLanStatusChange(next);
        setPairing(next.active_pairing ?? null);
        onNotify(t('已开启手机审批', 'Mobile approver enabled'));
      }
      await onRefresh();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e));
    } finally {
      setLanBusy(false);
    }
  }

  async function handleStartPair() {
    if (lanBusy) {
      return;
    }
    setLanBusy(true);
    try {
      const next = await client.startLanPairing();
      setPairing(next);
      if (lanStatus) {
        onLanStatusChange({ ...lanStatus, active_pairing: next });
      }
      await onRefresh();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e));
    } finally {
      setLanBusy(false);
    }
  }

  const callers = Array.from(new Set(leases.map((l) => l.caller)));

  return (
    <section
      className="page-grid"
      aria-label={t('AI 授权与手机审批', 'AI approvals and mobile approver')}
    >
      <div className="page-col">
        <div className="panel" data-auth-center>
        <div className="section-head">
          <div className="title-with-icon">
            <BotIcon size={16} />
            <h2>{t('AI 授权中心', 'AI Authorization Center')}</h2>
          </div>
          <div className="pill-row">
            <button
              type="button"
              className={`seg-btn ${tab === 'pending' ? 'active' : ''}`}
              onClick={() => setTab('pending')}
            >
              {t('待审批', 'Pending')} {pending.length > 0 ? `(${pending.length})` : ''}
            </button>
            <button
              type="button"
              className={`seg-btn ${tab === 'leases' ? 'active' : ''}`}
              onClick={() => setTab('leases')}
            >
              {t('已授权', 'Leases')} ({leases.length})
            </button>
            <button
              type="button"
              className={`seg-btn ${tab === 'history' ? 'active' : ''}`}
              onClick={() => setTab('history')}
            >
              {t('历史', 'History')}
            </button>
            <button
              type="button"
              className="btn ghost icon-only"
              aria-label={t('刷新授权中心', 'Refresh authorization center')}
              onClick={() => void onRefresh()}
            >
              <RefreshIcon size={13} />
            </button>
          </div>
        </div>

        {tab === 'pending' && (
          <div className="card-list">
            {pending.length === 0 ? (
              <div className="empty-box">{t('当前无待审批申请', 'No pending approval requests')}</div>
            ) : (
              pending.map((item) => {
                const ttl = leaseTtlMap[item.request_id] ?? 300;
                const uses = leaseUsesMap[item.request_id] ?? 3;
                const busy = busyId === item.request_id;
                return (
                  <div key={item.request_id} className="approval-card" data-pending-approval={item.request_id}>
                    <div className="approval-card-head">
                      <div className="entry-text">
                        <span className="entry-title">
                          {item.caller} · {item.entry_titles.join(', ') || item.action}
                        </span>
                        <span className="entry-sub mono">
                          {item.method ? `${item.method} ` : ''}
                          {item.target}
                        </span>
                      </div>
                      <span className="badge warn">{item.action}</span>
                    </div>
                    <div className="approval-controls">
                      <label className="compact-num">
                        <span>{t('秒', 's')}</span>
                        <input
                          type="number"
                          className="input mono"
                          min={10}
                          max={3600}
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          value={ttl}
                          onChange={(e) =>
                            setLeaseTtlMap((prev) => ({
                              ...prev,
                              [item.request_id]: Number(e.target.value) || 300
                            }))
                          }
                        />
                      </label>
                      <label className="compact-num">
                        <span>{t('次', 'uses')}</span>
                        <input
                          type="number"
                          className="input mono"
                          min={1}
                          max={50}
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          value={uses}
                          onChange={(e) =>
                            setLeaseUsesMap((prev) => ({
                              ...prev,
                              [item.request_id]: Number(e.target.value) || 1
                            }))
                          }
                        />
                      </label>
                      <div className="pill-row">
                        <button
                          type="button"
                          className="btn primary compact-btn"
                          disabled={busy}
                          onClick={() => void handleDecide(item, 'approve_once')}
                        >
                          <CheckIcon size={13} />
                          <span>{t('批准一次', 'Approve Once')}</span>
                        </button>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          disabled={busy}
                          onClick={() => void handleDecide(item, 'approve_lease')}
                        >
                          <span>{t('按租约批准', 'Approve Lease')}</span>
                        </button>
                        <button
                          type="button"
                          className="btn danger-ghost compact-btn"
                          disabled={busy}
                          onClick={() => void handleDecide(item, 'deny')}
                        >
                          <XIcon size={13} />
                          <span>{t('拒绝', 'Deny')}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {tab === 'leases' && (
          <div className="card-list">
            {callers.length > 1 && (
              <div className="pill-row">
                {callers.map((caller) => (
                  <button
                    key={caller}
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() =>
                      void client
                        .revokeCallerLeases(caller)
                        .then(() => onRefresh())
                        .then(() => onNotify(t(`已吊销 ${caller} 全部租约`, `Revoked all leases for ${caller}`)))
                    }
                  >
                    {t(`吊销 ${caller}`, `Revoke ${caller}`)}
                  </button>
                ))}
              </div>
            )}
            {leases.length === 0 ? (
              <div className="empty-box">{t('当前无活跃租约', 'No active leases')}</div>
            ) : (
              leases.map((lease) => {
                const scopeParts = [
                  ...(lease.allowed_actions ?? []),
                  ...(lease.allowed_methods ?? []),
                  ...(lease.allowed_path_prefixes ?? [])
                ];
                return (
                  <div key={lease.lease_id} className="device-card">
                    <div className="entry-text">
                      <span className="entry-title">
                        {lease.caller} · {lease.allowed_entries.join(', ')}
                      </span>
                      <span className="entry-sub mono">
                        {t(
                          `剩余 ${lease.remaining_uses} 次 · 截止 ${formatDateTime(lease.expires_at, locale)}`,
                          `${lease.remaining_uses} left · Expires ${formatDateTime(lease.expires_at, locale)}`
                        )}
                        {scopeParts.length > 0 ? ` · ${scopeParts.join(' ')}` : ''}
                      </span>
                    </div>
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        disabled={busyId === lease.lease_id}
                        onClick={() => void handleMintGateway(lease)}
                      >
                        <CopyIcon size={12} />
                        <span>{t('SDK 令牌', 'Gateway Token')}</span>
                      </button>
                      <button
                        type="button"
                        className="btn danger-ghost compact-btn"
                        onClick={() =>
                          void client
                            .revokeLease(lease.lease_id)
                            .then(() => onRefresh())
                            .then(() => onNotify(t('已吊销租约', 'Lease revoked')))
                        }
                      >
                        {t('吊销', 'Revoke')}
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {tab === 'history' && (
          <div className="card-list">
            {history.length === 0 ? (
              <div className="empty-box">{t('暂无审批记录', 'No approval history')}</div>
            ) : (
              history.slice(0, 30).map((ev) => (
                <div key={`${ev.request_id}-${ev.decided_at}`} className="device-card">
                  <div className="entry-text">
                    <span className="entry-title">
                      {ev.caller} · {ev.entry_titles.join(', ') || ev.action}
                    </span>
                    <span className="entry-sub mono">
                      {ev.target} · {ev.approver_device} · {formatDateTime(ev.decided_at, locale)}
                    </span>
                  </div>
                  <span
                    className={`badge ${
                      ev.outcome.startsWith('approved') ? 'ok' : ev.outcome === 'denied' ? 'danger' : 'warn'
                    }`}
                  >
                    {ev.outcome}
                  </span>
                </div>
              ))
            )}
          </div>
        )}
        </div>
      </div>

      <div className="page-col">
        <div className="panel" data-lan-approver-panel>
        <div className="section-head">
          <div className="title-with-icon">
            <PhoneIcon size={16} />
            <h2>{t('手机审批', 'Mobile Approver')}</h2>
            <span className={`badge ${lanStatus?.enabled ? 'ok' : ''}`}>
              {lanStatus?.enabled ? t('已开启', 'Active') : t('已关闭', 'Off')}
            </span>
          </div>
          <div className="pill-row">
            {!lanStatus?.enabled && (
              <input
                type="number"
                className="input mono"
                style={{ width: 88 }}
                min={1}
                max={65535}
                aria-label={t('审批端口', 'Approver port')}
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                value={portInput}
                onChange={(e) => setPortInput(e.target.value)}
              />
            )}
            {lanStatus?.enabled && (
              <>
                <span className="badge mono">:{portInput}</span>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  disabled={lanBusy}
                  onClick={() => void handleStartPair()}
                >
                  <ShieldIcon size={13} />
                  <span>{t('配对手机', 'Pair Phone')}</span>
                </button>
              </>
            )}
            <button
              type="button"
              className={`btn ${lanStatus?.enabled ? 'danger-ghost' : 'primary'} compact-btn`}
              disabled={lanBusy}
              onClick={() => void handleToggleLan()}
            >
              <span>{lanStatus?.enabled ? t('关闭', 'Disable') : t('开启', 'Enable')}</span>
            </button>
          </div>
        </div>

        {lanStatus?.enabled && lanStatus.lan_urls.length > 0 && (
          <div className="code-box mono">{lanStatus.lan_urls.join('  ·  ')}</div>
        )}

        {pairing && lanStatus?.enabled && (
          <div className="lan-pair-box">
            {pairing.qr_svg && (
              <div
                className="lan-qr-box"
                dangerouslySetInnerHTML={{ __html: pairing.qr_svg }}
              />
            )}
            <div className="entry-text">
              <span className="entry-title mono">
                {t('一次性配对码', 'Pair Code')}: {pairing.pair_code}
              </span>
              <span className="entry-sub mono">
                {t('有效期至', 'Expires')} {formatDateTime(pairing.expires_at, locale)}
              </span>
              <div className="pill-row">
                {pairing.lan_urls[0] && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() => {
                      const firstUrl = pairing.lan_urls[0];
                      if (firstUrl) {
                        void onCopy(firstUrl, t('已复制地址', 'Copied address'));
                      }
                    }}
                  >
                    <CopyIcon size={12} />
                    <span>{t('复制地址', 'Copy Address')}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() =>
                    void onCopy(pairing.qr_payload, t('已复制配对信息', 'Copied pairing payload'))
                  }
                >
                  <CopyIcon size={12} />
                  <span>{t('复制配对串', 'Copy Payload')}</span>
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="card-list">
          {!lanStatus || lanStatus.paired_devices.length === 0 ? (
            <div className="empty-box">{t('尚未配对审批手机', 'No paired approver phones')}</div>
          ) : (
            lanStatus.paired_devices.map((dev) => (
              <div key={dev.device_id} className="device-card">
                <div className="entry-text">
                  <span className="entry-title">{dev.name}</span>
                  <span className="entry-sub mono">
                    {formatDateTime(dev.paired_at, locale)}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn danger-ghost compact-btn"
                  onClick={() =>
                    void client
                      .removeLanDevice(dev.device_id)
                      .then(() => onRefresh())
                      .then(() => onNotify(t('已取消手机配对', 'Device unpaired')))
                  }
                >
                  {t('解绑', 'Unpair')}
                </button>
              </div>
            ))
          )}
        </div>
        </div>
      </div>
    </section>
  );
}
