import { useEffect, useRef, useState } from 'react';
import {
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  DetectedBiometricDevice
} from './api';
import { useI18n } from './i18n';
import {
  BotIcon,
  CheckIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  FolderIcon,
  GlobeIcon,
  KeyIcon,
  ShieldIcon,
  WandIcon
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
  onScanCloudKdbx?: () => Promise<string[]>;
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
  onOpenPasswordGenerator?: (onApply: (pw: string) => void) => void;
  onFinish: () => void;
}

function measureStrength(
  pw: string,
  t: (zh: string, en: string) => string
): { score: number; label: string } {
  if (!pw) {
    return { score: 0, label: '' };
  }
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 14) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score += 1;
  const labels = [
    '',
    t('较弱', 'Weak'),
    t('中等', 'Fair'),
    t('强', 'Strong'),
    t('极强', 'Very Strong')
  ];
  return { score, label: labels[score] ?? t('强', 'Strong') };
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
  onScanCloudKdbx,
  onSaveKdbx,
  onPickKeyfile,
  onGenerateKeyfile,
  onOpenKdbx,
  onCreateKdbx,
  onToggleBrowser,
  onInstallCli,
  onInstallSkill,
  onOpenPasswordGenerator,
  onFinish
}: WizardProps) {
  const { t } = useI18n();
  const [step, setStep] = useState<1 | 2>(1);
  const [mode, setMode] = useState<'open' | 'create'>(
    suggestedKdbxFiles.length > 0 ? 'open' : 'create'
  );
  const [dbPath, setDbPath] = useState(initialDbPath);
  const [discoveredFiles, setDiscoveredFiles] = useState<string[]>(suggestedKdbxFiles);
  const [scanningCloud, setScanningCloud] = useState(false);
  const [keyfilePath, setKeyfilePath] = useState('');
  const [dbName, setDbName] = useState('WirePass');
  const [masterPass, setMasterPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [stepErr, setStepErr] = useState<string | null>(null);

  useEffect(() => {
    if (!dbPath && initialDbPath) {
      setDbPath(initialDbPath);
    }
  }, [dbPath, initialDbPath]);

  useEffect(() => {
    if (suggestedKdbxFiles.length > 0) {
      setDiscoveredFiles(suggestedKdbxFiles);
    }
  }, [suggestedKdbxFiles]);

  async function handleScanCloudKdbx() {
    if (!onScanCloudKdbx) {
      return;
    }
    setScanningCloud(true);
    setStepErr(null);
    try {
      const files = await onScanCloudKdbx();
      setDiscoveredFiles(files);
      if (files.length === 0) {
        setStepErr(t('未在网盘目录中发现数据库文件', 'No database files found in cloud drives'));
      }
    } catch {
      setStepErr(t('扫描网盘目录失败', 'Failed to scan cloud drives'));
    } finally {
      setScanningCloud(false);
    }
  }

  const strength = measureStrength(masterPass, t);

  async function handleStep1Submit() {
    if (busyRef.current) {
      return;
    }
    setStepErr(null);
    if (!dbPath.trim()) {
      setStepErr(t('请选择或输入数据库文件路径', 'Choose or enter a database file path'));
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      if (mode === 'open') {
        await onOpenKdbx(dbPath.trim(), keyfilePath.trim());
      } else {
        if (masterPass.length < 8) {
          setStepErr(t('主密码至少需要 8 位字符', 'Master password must be at least 8 characters'));
          return;
        }
        if (masterPass !== confirmPass) {
          setStepErr(t('两次输入的主密码不一致', 'Master passwords do not match'));
          return;
        }
        await onCreateKdbx(dbPath.trim(), keyfilePath.trim(), masterPass, dbName.trim());
        setMasterPass('');
        setConfirmPass('');
      }
      setStep(2);
    } catch (err) {
      setStepErr(
        typeof err === 'string' ? err : err instanceof Error ? err.message : t('操作失败', 'Operation failed')
      );
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  return (
    <div className="wizard-screen" role="dialog" aria-label={t('WirePass 数据库引导', 'WirePass Setup')}>
      <div className="wizard-card">
        <header className="wizard-header">
          <div className="wizard-brand">
            <span className="brand-badge">
              <ShieldIcon size={20} />
            </span>
            <div>
              <h1>WirePass</h1>
            </div>
          </div>
          {canDismiss && (
            <button type="button" className="btn ghost" onClick={onFinish}>
              {t('返回主界面', 'Back')}
            </button>
          )}
        </header>

        <nav className="stepper two" aria-label={t('引导步骤', 'Setup Steps')}>
          <button
            type="button"
            className={`step-pill ${step === 1 ? 'active' : 'done'}`}
            onClick={() => setStep(1)}
          >
            <span className="step-num">{step > 1 ? <CheckIcon size={12} /> : '1'}</span>
            <span>{t('数据库', 'Database')}</span>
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
            <span>{t('快捷集成', 'Quick Integrations')}</span>
          </button>
        </nav>

        {stepErr && (
          <div className="alert" role="alert">
            {stepErr}
          </div>
        )}

        {step === 1 && (
          <div className="wizard-body">
            <div className="seg-pair" role="tablist" aria-label={t('数据库操作', 'Database Action')}>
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
                {t('打开已有', 'Open Existing')}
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
                {t('新建数据库', 'Create New')}
              </button>
            </div>

            {mode === 'open' && discoveredFiles.length > 0 && (
              <div className="chip-row" aria-label={t('已发现的数据库', 'Detected Databases')}>
                {discoveredFiles.map((file) => (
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
                {t('数据库路径', 'Database Path')}
              </label>
              <div className="input-row">
                <input
                  id="wiz-db"
                  className="input mono"
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  placeholder="~/WirePass.kdbx"
                  value={dbPath}
                  onChange={(e) => setDbPath(e.target.value)}
                />
                {isTauri && (
                  <>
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
                      <span>{t('浏览', 'Browse')}</span>
                    </button>
                    {mode === 'open' && onScanCloudKdbx && (
                      <button
                        type="button"
                        className="btn ghost"
                        disabled={scanningCloud}
                        onClick={() => void handleScanCloudKdbx()}
                      >
                        <GlobeIcon size={14} />
                        <span>
                          {scanningCloud ? t('扫描中…', 'Scanning…') : t('扫描网盘', 'Scan Cloud')}
                        </span>
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="wiz-kf">
                {t('密钥文件', 'Key File')}
              </label>
              <div className="input-row">
                <input
                  id="wiz-kf"
                  className="input mono"
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  placeholder={t('留空则不使用', 'Optional')}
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
                      {t('选择', 'Choose')}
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
                        {t('生成', 'Generate')}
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
                    {t('数据库名称', 'Database Name')}
                  </label>
                  <input
                    id="wiz-name"
                    className="input"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    value={dbName}
                    onChange={(e) => setDbName(e.target.value)}
                  />
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="wiz-pw">
                    {t('主密码', 'Master Password')}
                  </label>
                  <div className="input-row">
                    <input
                      id="wiz-pw"
                      className="input"
                      type={showPass ? 'text' : 'password'}
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      placeholder={t('至少 8 位字符', 'At least 8 characters')}
                      value={masterPass}
                      onChange={(e) => setMasterPass(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn ghost icon-only"
                      aria-label={showPass ? t('隐藏密码', 'Hide password') : t('显示密码', 'Show password')}
                      onClick={() => setShowPass((v) => !v)}
                    >
                      {showPass ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                    </button>
                    {onOpenPasswordGenerator && (
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        aria-label={t('打开密码生成器', 'Open password generator')}
                        onClick={() =>
                          onOpenPasswordGenerator((pw) => {
                            setMasterPass(pw);
                            setConfirmPass(pw);
                            setShowPass(true);
                          })
                        }
                      >
                        <WandIcon size={13} />
                        <span>{t('生成', 'Generate')}</span>
                      </button>
                    )}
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
                    {t('确认主密码', 'Confirm Master Password')}
                  </label>
                  <input
                    id="wiz-pw2"
                    className="input"
                    type={showPass ? 'text' : 'password'}
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    placeholder={t('再次输入主密码', 'Re-enter master password')}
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
                {busy
                  ? t('正在处理…', 'Working…')
                  : mode === 'open'
                    ? t('继续', 'Continue')
                    : t('创建并继续', 'Create & Continue')}
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="wizard-body">
            <div className="mini-card">
              <div className="title-with-icon">
                <GlobeIcon size={16} />
                <h3>{t('浏览器自动填充', 'Browser Autofill')}</h3>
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
                  <h3>{t('命令行与 AI 技能', 'CLI & AI Skill')}</h3>
                </div>
                <div className="pill-row">
                  <button
                    type="button"
                    className={`btn ${cliStatus?.cli_installed ? 'ghost' : 'primary'} compact-btn`}
                    onClick={() => void onInstallCli()}
                  >
                    {cliStatus?.cli_installed ? t('CLI 已安装', 'CLI Installed') : t('安装 CLI', 'Install CLI')}
                  </button>
                  <button
                    type="button"
                    className={`btn ${cliStatus?.skill_installed ? 'ghost' : 'primary'} compact-btn`}
                    onClick={() => void onInstallSkill()}
                  >
                    {cliStatus?.skill_installed ? t('技能已安装', 'Skill Installed') : t('安装技能', 'Install Skill')}
                  </button>
                </div>
              </div>

              <div className="mini-card">
                <div className="title-with-icon">
                  <FingerprintIcon size={16} />
                  <h3>{t('指纹解锁', 'Biometric Unlock')}</h3>
                </div>
                <div className="pill-row">
                  {bioDevices.length === 0 ? (
                    <span className="badge">{t('未检测到指纹设备', 'No biometric device detected')}</span>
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
                {t('上一步', 'Back')}
              </button>
              <button type="button" className="btn primary" onClick={onFinish}>
                {t('进入 WirePass', 'Open WirePass')}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
