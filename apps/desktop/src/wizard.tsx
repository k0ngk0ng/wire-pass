import { useEffect, useState } from 'react';
import { DetectedBiometricDevice } from './api';
import {
  BotIcon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  FolderIcon,
  GlobeIcon,
  RefreshIcon,
  ShieldIcon,
  UploadIcon
} from './icons';

export interface EmergencyKitDto {
  vault_id: string;
  secret_key_formatted: string;
  qr_svg: string;
}

export interface WizardProps {
  canDismiss: boolean;
  hasLocalSecretKey: boolean;
  initialVaultDir: string;
  suggestedDirs: string[];
  defaultDeviceLabel: string;
  bioDevices: DetectedBiometricDevice[];
  isTauri: boolean;
  onPickDirectory: () => Promise<string | null>;
  onCreateVault: (
    vaultDir: string,
    masterPassword: string,
    deviceLabel: string
  ) => Promise<EmergencyKitDto>;
  onOpenVault: (vaultDir: string, secretKey: string) => Promise<void>;
  onRescanBio: () => Promise<void>;
  onCopyText: (text: string, label?: string) => Promise<void>;
  onFinish: (openImport?: boolean) => void;
}

type WizardStep = 1 | 2 | 3 | 4;

const MCP_SNIPPET = JSON.stringify(
  {
    mcpServers: {
      wirepass: {
        command: 'wire-pass',
        args: ['mcp']
      }
    }
  },
  null,
  2
);

function formatSuggestedLabel(dir: string): string {
  if (dir.includes('OneDrive')) {
    const parts = dir.split(/[/\\]/);
    const od = parts.find((p) => p.startsWith('OneDrive')) ?? 'OneDrive';
    return `${od} · WirePass`;
  }
  return '本机目录';
}

function measureStrength(pw: string): { score: number; label: string } {
  if (!pw) {
    return { score: 0, label: '' };
  }
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 14) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score += 1;
  const labels = ['', '较弱', '中等', '强', '极强'];
  return { score, label: labels[score] ?? '强' };
}

function formatDriverLabel(driver: string): string {
  switch (driver) {
    case 'macos_touch_id':
      return 'Touch ID';
    case 'fido2_ctap_bio':
      return 'USB FIDO2 指纹';
    case 'usb_serial_moc':
      return 'USB 串口指纹';
    case 'windows_hello':
      return 'Windows Hello';
    case 'linux_fprintd':
      return 'Linux 指纹';
    default:
      return driver;
  }
}

function downloadEmergencyKitHtml(kit: EmergencyKitDto, vaultDir: string): void {
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<title>WirePass Emergency Kit</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:680px;margin:40px auto;padding:24px;color:#0f172a}
.box{border:2px solid #0f172a;border-radius:12px;padding:24px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f5f9;padding:10px 12px;border-radius:8px;word-break:break-all;font-size:15px}
.qr{margin:20px 0}
.k{font-size:12px;color:#475569;margin-top:16px;margin-bottom:4px}
</style>
</head>
<body>
<div class="box">
<h1>WirePass 离线急救卡</h1>
<div class="k">Vault ID</div>
<div class="mono">${kit.vault_id}</div>
<div class="k">离线安全密钥 (Secret Key)</div>
<div class="mono">${kit.secret_key_formatted}</div>
<div class="k">同步目录</div>
<div class="mono">${vaultDir}</div>
<div class="qr">${kit.qr_svg}</div>
</div>
</body>
</html>`;
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `WirePass-Emergency-Kit-${kit.vault_id.slice(0, 8)}.html`;
  a.click();
  URL.revokeObjectURL(url);
}

export function SetupWizard({
  canDismiss,
  hasLocalSecretKey,
  initialVaultDir,
  suggestedDirs,
  defaultDeviceLabel,
  bioDevices,
  isTauri,
  onPickDirectory,
  onCreateVault,
  onOpenVault,
  onRescanBio,
  onCopyText,
  onFinish
}: WizardProps) {
  const [step, setStep] = useState<WizardStep>(1);
  const [mode, setMode] = useState<'create' | 'open'>('create');
  const [vaultDir, setVaultDir] = useState(initialVaultDir);
  const [openSecretKey, setOpenSecretKey] = useState('');
  const [deviceLabel, setDeviceLabel] = useState(defaultDeviceLabel || 'my-mac');
  const [masterPass, setMasterPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const [stepErr, setStepErr] = useState<string | null>(null);
  const [kit, setKit] = useState<EmergencyKitDto | null>(null);

  useEffect(() => {
    if (!vaultDir && initialVaultDir) {
      setVaultDir(initialVaultDir);
    }
  }, [initialVaultDir, vaultDir]);

  useEffect(() => {
    if (defaultDeviceLabel && deviceLabel === 'my-mac') {
      setDeviceLabel(defaultDeviceLabel);
    }
  }, [defaultDeviceLabel, deviceLabel]);

  const strength = measureStrength(masterPass);
  const steps: { id: WizardStep; title: string }[] = [
    { id: 1, title: '同步目录' },
    { id: 2, title: '主密码与急救卡' },
    { id: 3, title: '指纹解锁' },
    { id: 4, title: '浏览器与 AI' }
  ];

  async function handleBrowse() {
    const picked = await onPickDirectory();
    if (picked) {
      setVaultDir(picked);
    }
  }

  async function handleStep1Next() {
    setStepErr(null);
    if (!vaultDir.trim()) {
      setStepErr('请选择或输入同步目录');
      return;
    }
    if (mode === 'create') {
      setStep(2);
      return;
    }
    setBusy(true);
    try {
      await onOpenVault(vaultDir.trim(), openSecretKey.trim());
      setStep(3);
      void onRescanBio();
    } catch (err) {
      setStepErr(typeof err === 'string' ? err : err instanceof Error ? err.message : '打开失败');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreate() {
    setStepErr(null);
    if (masterPass.length < 8) {
      setStepErr('主密码至少 8 位');
      return;
    }
    if (masterPass !== confirmPass) {
      setStepErr('两次输入的主密码不一致');
      return;
    }
    setBusy(true);
    try {
      const created = await onCreateVault(vaultDir.trim(), masterPass, deviceLabel.trim());
      setKit(created);
      setMasterPass('');
      setConfirmPass('');
    } catch (err) {
      setStepErr(typeof err === 'string' ? err : err instanceof Error ? err.message : '创建失败');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="wizard-screen" role="dialog" aria-label="WirePass 初始化向导">
      <div className="wizard-card">
        <header className="wizard-header">
          <div className="wizard-brand">
            <span className="brand-badge">
              <ShieldIcon size={20} />
            </span>
            <div>
              <h1>WirePass</h1>
              <span className="wizard-sub">本地零信任 · OneDrive 同步</span>
            </div>
          </div>
          {canDismiss && (
            <button type="button" className="btn ghost" onClick={() => onFinish(false)}>
              退出向导
            </button>
          )}
        </header>

        <nav className="stepper" aria-label="设置步骤">
          {steps.map((s) => {
            const done = step > s.id || (s.id === 2 && mode === 'open' && step > 2);
            const active = step === s.id;
            const clickable = canDismiss || s.id <= step;
            return (
              <button
                key={s.id}
                type="button"
                className={`step-pill ${active ? 'active' : ''} ${done ? 'done' : ''}`}
                disabled={!clickable}
                onClick={() => {
                  if (clickable) {
                    setStepErr(null);
                    setStep(s.id);
                    if (s.id === 3) {
                      void onRescanBio();
                    }
                  }
                }}
              >
                <span className="step-num">{done ? <CheckIcon size={12} /> : s.id}</span>
                <span>{s.title}</span>
              </button>
            );
          })}
        </nav>

        {stepErr && (
          <div className="alert" role="alert">
            {stepErr}
          </div>
        )}

        {step === 1 && (
          <div className="wizard-body">
            <div className="seg-pair" role="tablist" aria-label="初始化方式">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'create'}
                className={`seg-tab ${mode === 'create' ? 'active' : ''}`}
                onClick={() => {
                  setMode('create');
                  setStepErr(null);
                }}
              >
                新建保险库
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'open'}
                className={`seg-tab ${mode === 'open' ? 'active' : ''}`}
                onClick={() => {
                  setMode('open');
                  setStepErr(null);
                }}
              >
                打开已有保险库
              </button>
            </div>

            {suggestedDirs.length > 0 && (
              <div className="chip-row" aria-label="推荐同步目录">
                {suggestedDirs.map((dir) => (
                  <button
                    key={dir}
                    type="button"
                    className={`dir-chip ${vaultDir === dir ? 'active' : ''}`}
                    onClick={() => setVaultDir(dir)}
                    title={dir}
                  >
                    <FolderIcon size={14} />
                    <span>{formatSuggestedLabel(dir)}</span>
                  </button>
                ))}
              </div>
            )}

            <div className="field-group">
              <label className="field-label" htmlFor="wizard-dir">
                同步文件夹
              </label>
              <div className="input-row">
                <input
                  id="wizard-dir"
                  className="input mono"
                  placeholder="~/OneDrive/WirePass"
                  value={vaultDir}
                  onChange={(e) => setVaultDir(e.target.value)}
                />
                {isTauri && (
                  <button type="button" className="btn ghost" onClick={() => void handleBrowse()}>
                    <FolderIcon size={14} />
                    <span>选择</span>
                  </button>
                )}
              </div>
            </div>

            {mode === 'open' && !hasLocalSecretKey && (
              <div className="field-group">
                <label className="field-label" htmlFor="wizard-sk">
                  离线安全密钥（可选，新电脑首次打开时填写）
                </label>
                <input
                  id="wizard-sk"
                  className="input mono"
                  type="password"
                  placeholder="WP-XXXXX-XXXXX-..."
                  value={openSecretKey}
                  onChange={(e) => setOpenSecretKey(e.target.value)}
                />
              </div>
            )}

            <div className="wizard-actions">
              <span />
              <button
                type="button"
                className="btn primary"
                disabled={busy}
                onClick={() => void handleStep1Next()}
              >
                {busy ? '正在打开...' : mode === 'create' ? '下一步' : '打开并继续'}
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="wizard-body">
            {!kit ? (
              <>
                <div className="field-group">
                  <label className="field-label" htmlFor="wizard-dev">
                    当前设备名称
                  </label>
                  <input
                    id="wizard-dev"
                    className="input"
                    value={deviceLabel}
                    onChange={(e) => setDeviceLabel(e.target.value)}
                  />
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="wizard-pw">
                    主密码（至少 8 位）
                  </label>
                  <div className="input-row">
                    <input
                      id="wizard-pw"
                      className="input"
                      type={showPass ? 'text' : 'password'}
                      placeholder="输入高强度主密码"
                      value={masterPass}
                      onChange={(e) => setMasterPass(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn ghost icon-only"
                      aria-label={showPass ? '隐藏密码' : '显示密码'}
                      onClick={() => setShowPass((v) => !v)}
                    >
                      {showPass ? <EyeOffIcon size={16} /> : <EyeIcon size={16} />}
                    </button>
                  </div>
                  {masterPass && (
                    <div className="strength-row">
                      <div className="strength-bars">
                        {[1, 2, 3, 4].map((n) => (
                          <span
                            key={n}
                            className={`strength-seg ${strength.score >= n ? `lvl-${strength.score}` : ''}`}
                          />
                        ))}
                      </div>
                      <span className="strength-text">{strength.label}</span>
                    </div>
                  )}
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="wizard-pw2">
                    确认主密码
                  </label>
                  <input
                    id="wizard-pw2"
                    className="input"
                    type={showPass ? 'text' : 'password'}
                    placeholder="再次输入主密码"
                    value={confirmPass}
                    onChange={(e) => setConfirmPass(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        void handleCreate();
                      }
                    }}
                  />
                </div>

                <div className="wizard-actions">
                  <button type="button" className="btn ghost" onClick={() => setStep(1)}>
                    上一步
                  </button>
                  <button
                    type="button"
                    className="btn primary"
                    disabled={busy}
                    onClick={() => void handleCreate()}
                  >
                    {busy ? '正在创建...' : '创建保险库'}
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="kit-card">
                  <img
                    className="kit-qr"
                    alt="急救卡二维码"
                    width={152}
                    height={152}
                    src={`data:image/svg+xml;utf8,${encodeURIComponent(kit.qr_svg)}`}
                  />
                  <div className="kit-meta">
                    <span className="badge ok">已保存本机离线密钥</span>
                    <div className="kit-field">
                      <span className="kv-k">保险库编号</span>
                      <span className="mono">{kit.vault_id}</span>
                    </div>
                    <div className="kit-field">
                      <span className="kv-k">离线安全密钥（请妥善备份，不同步至云端）</span>
                      <code className="mono secret-box">{kit.secret_key_formatted}</code>
                    </div>
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => void onCopyText(kit.secret_key_formatted, '已复制离线安全密钥')}
                      >
                        <CopyIcon size={14} />
                        <span>复制密钥</span>
                      </button>
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => downloadEmergencyKitHtml(kit, vaultDir)}
                      >
                        <DownloadIcon size={14} />
                        <span>下载急救卡</span>
                      </button>
                    </div>
                  </div>
                </div>

                <div className="wizard-actions">
                  <span />
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => {
                      setStep(3);
                      void onRescanBio();
                    }}
                  >
                    已备份，下一步
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="wizard-body">
            <div className="section-head">
              <div className="title-with-icon">
                <FingerprintIcon size={18} />
                <h2>已检测到的生物识别设备</h2>
              </div>
              <button type="button" className="btn ghost" onClick={() => void onRescanBio()}>
                <RefreshIcon size={14} />
                <span>重新扫描</span>
              </button>
            </div>

            <div className="card-list">
              {bioDevices.length === 0 ? (
                <div className="empty-box">未检测到指纹设备，插入外置 USB 指纹仪后点击重新扫描</div>
              ) : (
                bioDevices.map((dev) => (
                  <div key={dev.id} className="device-card">
                    <div>
                      <div className="entry-title">{dev.name}</div>
                      <div className="entry-handle mono">{formatDriverLabel(dev.driver)}</div>
                    </div>
                    <div className="pill-row">
                      <span className="badge ok">
                        {dev.trust_boundary === 'hardware_crypto_bound' ? '硬件加密' : '外置门禁'}
                      </span>
                      {dev.supports_hmac_secret && <span className="badge">HMAC-SECRET</span>}
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="cmd-bar">
              <code className="mono">wire-pass bio enroll</code>
              <button
                type="button"
                className="btn ghost"
                onClick={() => void onCopyText('wire-pass bio enroll', '已复制录入命令')}
              >
                <CopyIcon size={14} />
                <span>复制绑定命令</span>
              </button>
            </div>

            <div className="wizard-actions">
              <button
                type="button"
                className="btn ghost"
                onClick={() => setStep(mode === 'create' ? 2 : 1)}
              >
                上一步
              </button>
              <button type="button" className="btn primary" onClick={() => setStep(4)}>
                下一步
              </button>
            </div>
          </div>
        )}

        {step === 4 && (
          <div className="wizard-body">
            <div className="two-col">
              <div className="mini-card">
                <div className="title-with-icon">
                  <GlobeIcon size={16} />
                  <h3>浏览器插件</h3>
                </div>
                <div className="pill-row">
                  <span className="badge">Chrome</span>
                  <span className="badge">Edge</span>
                  <span className="badge">Firefox</span>
                  <span className="badge">Safari</span>
                </div>
                <div className="cmd-bar compact">
                  <code className="mono">wire-pass install-nmh --auto</code>
                  <button
                    type="button"
                    className="btn ghost icon-only"
                    aria-label="复制浏览器宿主注册命令"
                    onClick={() => void onCopyText('wire-pass install-nmh --auto', '已复制注册命令')}
                  >
                    <CopyIcon size={14} />
                  </button>
                </div>
              </div>

              <div className="mini-card">
                <div className="title-with-icon">
                  <BotIcon size={16} />
                  <h3>AI 代理接入 (MCP)</h3>
                </div>
                <pre className="code-box mono">{MCP_SNIPPET}</pre>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => void onCopyText(MCP_SNIPPET, '已复制 MCP 配置')}
                >
                  <CopyIcon size={14} />
                  <span>复制配置</span>
                </button>
              </div>
            </div>

            <div className="wizard-actions">
              <button type="button" className="btn ghost" onClick={() => setStep(3)}>
                上一步
              </button>
              <div className="pill-row">
                <button type="button" className="btn ghost" onClick={() => onFinish(true)}>
                  <UploadIcon size={14} />
                  <span>导入 KeePassXC</span>
                </button>
                <button type="button" className="btn primary" onClick={() => onFinish(false)}>
                  进入 WirePass
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
