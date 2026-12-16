import { useEffect, useState } from 'react';
import {
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  DetectedBiometricDevice
} from './api';
import {
  BotIcon,
  CheckIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  FolderIcon,
  GlobeIcon,
  KeyIcon,
  ShieldIcon
} from './icons';

export interface WizardProps {
  canDismiss: boolean;
  initialDbPath: string;
  suggestedKdbxFiles: string[];
  isTauri: boolean;
  bioDevices: DetectedBiometricDevice[];
  browsers: BrowserIntegrationStatus[];
  cliStatus: CliAndSkillStatus | null;
  onPickKdbx: () => Promise<string | null>;
  onSaveKdbx: () => Promise<string | null>;
  onPickKeyfile: () => Promise<string | null>;
  onGenerateKeyfile: () => Promise<string | null>;
  onOpenKdbx: (dbPath: string, keyfilePath: string) => Promise<void>;
  onCreateKdbx: (
    dbPath: string,
    keyfilePath: string,
    masterPassword: string,
    dbName: string
  ) => Promise<void>;
  onToggleBrowser: (browserId: string, enabled: boolean) => Promise<void>;
  onInstallCli: () => Promise<void>;
  onInstallSkill: () => Promise<void>;
  onFinish: () => void;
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

function fileBasename(p: string): string {
  const parts = p.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] ?? p;
}

export function SetupWizard({
  canDismiss,
  initialDbPath,
  suggestedKdbxFiles,
  isTauri,
  bioDevices,
  browsers,
  cliStatus,
  onPickKdbx,
  onSaveKdbx,
  onPickKeyfile,
  onGenerateKeyfile,
  onOpenKdbx,
  onCreateKdbx,
  onToggleBrowser,
  onInstallCli,
  onInstallSkill,
  onFinish
}: WizardProps) {
  const [step, setStep] = useState<1 | 2>(1);
  const [mode, setMode] = useState<'open' | 'create'>(
    suggestedKdbxFiles.length > 0 ? 'open' : 'create'
  );
  const [dbPath, setDbPath] = useState(initialDbPath);
  const [keyfilePath, setKeyfilePath] = useState('');
  const [dbName, setDbName] = useState('WirePass');
  const [masterPass, setMasterPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const [stepErr, setStepErr] = useState<string | null>(null);

  useEffect(() => {
    if (!dbPath && initialDbPath) {
      setDbPath(initialDbPath);
    }
  }, [dbPath, initialDbPath]);

  const strength = measureStrength(masterPass);

  async function handleStep1Submit() {
    setStepErr(null);
    if (!dbPath.trim()) {
      setStepErr('请选择或输入 .kdbx 数据库文件路径');
      return;
    }
    setBusy(true);
    try {
      if (mode === 'open') {
        await onOpenKdbx(dbPath.trim(), keyfilePath.trim());
      } else {
        if (masterPass.length < 8) {
          setStepErr('主密码至少需要 8 位字符');
          return;
        }
        if (masterPass !== confirmPass) {
          setStepErr('两次输入的主密码不一致');
          return;
        }
        await onCreateKdbx(dbPath.trim(), keyfilePath.trim(), masterPass, dbName.trim());
        setMasterPass('');
        setConfirmPass('');
      }
      setStep(2);
    } catch (err) {
      setStepErr(typeof err === 'string' ? err : err instanceof Error ? err.message : '操作失败');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="wizard-screen" role="dialog" aria-label="WirePass 数据库引导">
      <div className="wizard-card">
        <header className="wizard-header">
          <div className="wizard-brand">
            <span className="brand-badge">
              <ShieldIcon size={20} />
            </span>
            <div>
              <h1>WirePass</h1>
              <span className="wizard-sub">标准 KeePass (.kdbx) · 与 KeePassXC 完全互通</span>
            </div>
          </div>
          {canDismiss && (
            <button type="button" className="btn ghost" onClick={onFinish}>
              返回主界面
            </button>
          )}
        </header>

        <nav className="stepper two" aria-label="引导步骤">
          <button
            type="button"
            className={`step-pill ${step === 1 ? 'active' : 'done'}`}
            onClick={() => setStep(1)}
          >
            <span className="step-num">{step > 1 ? <CheckIcon size={12} /> : '1'}</span>
            <span>选择或新建 .kdbx 数据库</span>
          </button>
          <button
            type="button"
            className={`step-pill ${step === 2 ? 'active' : ''}`}
            disabled={!canDismiss && step < 2}
            onClick={() => {
              if (canDismiss || step === 2) {
                setStep(2);
              }
            }}
          >
            <span className="step-num">2</span>
            <span>一键启用浏览器、CLI 与 AI Skill</span>
          </button>
        </nav>

        {stepErr && (
          <div className="alert" role="alert">
            {stepErr}
          </div>
        )}

        {step === 1 && (
          <div className="wizard-body">
            <div className="seg-pair" role="tablist" aria-label="数据库操作">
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
                打开已有 .kdbx（直接兼容 KeePassXC）
              </button>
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
                新建 .kdbx 数据库
              </button>
            </div>

            {mode === 'open' && suggestedKdbxFiles.length > 0 && (
              <div className="chip-row" aria-label="OneDrive 中发现的 .kdbx">
                {suggestedKdbxFiles.map((file) => (
                  <button
                    key={file}
                    type="button"
                    className={`dir-chip ${dbPath === file ? 'active' : ''}`}
                    onClick={() => setDbPath(file)}
                    title={file}
                  >
                    <KeyIcon size={13} />
                    <span>{fileBasename(file)}</span>
                  </button>
                ))}
              </div>
            )}

            <div className="field-group">
              <label className="field-label" htmlFor="wiz-db">
                .kdbx 数据库路径（建议放在 OneDrive 同步目录）
              </label>
              <div className="input-row">
                <input
                  id="wiz-db"
                  className="input mono"
                  placeholder="~/OneDrive/passwords.kdbx"
                  value={dbPath}
                  onChange={(e) => setDbPath(e.target.value)}
                />
                {isTauri && (
                  <button
                    type="button"
                    className="btn ghost"
                    onClick={() =>
                      void (mode === 'open' ? onPickKdbx() : onSaveKdbx()).then((p) => {
                        if (p) setDbPath(p);
                      })
                    }
                  >
                    <FolderIcon size={14} />
                    <span>浏览</span>
                  </button>
                )}
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="wiz-kf">
                本机密钥文件 .keyx（可选，不上传 OneDrive，等效 1Password Secret Key）
              </label>
              <div className="input-row">
                <input
                  id="wiz-kf"
                  className="input mono"
                  placeholder="留空则仅使用主密码"
                  value={keyfilePath}
                  onChange={(e) => setKeyfilePath(e.target.value)}
                />
                {isTauri && (
                  <>
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() =>
                        void onPickKeyfile().then((p) => {
                          if (p) setKeyfilePath(p);
                        })
                      }
                    >
                      选择
                    </button>
                    {mode === 'create' && (
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() =>
                          void onGenerateKeyfile().then((p) => {
                            if (p) setKeyfilePath(p);
                          })
                        }
                      >
                        生成 .keyx
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>

            {mode === 'create' && (
              <>
                <div className="field-group">
                  <label className="field-label" htmlFor="wiz-name">
                    数据库名称
                  </label>
                  <input
                    id="wiz-name"
                    className="input"
                    value={dbName}
                    onChange={(e) => setDbName(e.target.value)}
                  />
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="wiz-pw">
                    主密码（至少 8 位）
                  </label>
                  <div className="input-row">
                    <input
                      id="wiz-pw"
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
                      {showPass ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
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
                  <label className="field-label" htmlFor="wiz-pw2">
                    确认主密码
                  </label>
                  <input
                    id="wiz-pw2"
                    className="input"
                    type={showPass ? 'text' : 'password'}
                    placeholder="再次输入主密码"
                    value={confirmPass}
                    onChange={(e) => setConfirmPass(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        void handleStep1Submit();
                      }
                    }}
                  />
                </div>
              </>
            )}

            <div className="wizard-actions">
              <span />
              <button
                type="button"
                className="btn primary"
                disabled={busy}
                onClick={() => void handleStep1Submit()}
              >
                {busy ? '正在处理...' : mode === 'open' ? '打开数据库并继续' : '创建 KDBX 4.0 并继续'}
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="wizard-body">
            <div className="mini-card">
              <div className="title-with-icon">
                <GlobeIcon size={16} />
                <h3>一键启用浏览器自动填充（全自动写入配置）</h3>
              </div>
              <div className="chip-row">
                {browsers.slice(0, 4).map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    className={`dir-chip ${b.enabled ? 'active' : ''}`}
                    onClick={() => void onToggleBrowser(b.id, !b.enabled)}
                  >
                    {b.enabled && <CheckIcon size={12} />}
                    <span>{b.name}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="two-col">
              <div className="mini-card">
                <div className="title-with-icon">
                  <BotIcon size={16} />
                  <h3>CLI 与 AI Skill（无 MCP）</h3>
                </div>
                <div className="pill-row">
                  <button
                    type="button"
                    className={`btn ${cliStatus?.cli_installed ? 'ghost' : 'primary'} compact-btn`}
                    onClick={() => void onInstallCli()}
                  >
                    {cliStatus?.cli_installed ? 'CLI 已安装' : '一键安装 wirepass CLI'}
                  </button>
                  <button
                    type="button"
                    className={`btn ${cliStatus?.skill_installed ? 'ghost' : 'primary'} compact-btn`}
                    onClick={() => void onInstallSkill()}
                  >
                    {cliStatus?.skill_installed ? 'AI Skill 已安装' : '一键安装 AI Skill'}
                  </button>
                </div>
              </div>

              <div className="mini-card">
                <div className="title-with-icon">
                  <FingerprintIcon size={16} />
                  <h3>指纹快速解锁</h3>
                </div>
                <div className="pill-row">
                  {bioDevices.length === 0 ? (
                    <span className="badge">未检测到指纹设备</span>
                  ) : (
                    bioDevices.map((d) => (
                      <span key={d.id} className="badge ok">
                        {d.name}
                      </span>
                    ))
                  )}
                </div>
              </div>
            </div>

            <div className="wizard-actions">
              <button type="button" className="btn ghost" onClick={() => setStep(1)}>
                上一步
              </button>
              <button type="button" className="btn primary" onClick={onFinish}>
                进入 WirePass
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
