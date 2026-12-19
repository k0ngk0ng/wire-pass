import { KeyboardEvent as ReactKeyboardEvent, useEffect, useState } from 'react';
import {
  BackupRunReport,
  BackupStatusDto,
  BackupTargetConfig,
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  ConnectionProbe,
  RemoteSyncResult,
  SyncStatusDto,
  SyncTarget,
  SyncTargetKind,
  UpdateCheckResult
} from './api';
import {
  BotIcon,
  CheckIcon,
  CompassIcon,
  CopyIcon,
  FolderIcon,
  GlobeIcon,
  KeyIcon,
  LockIcon,
  RefreshIcon,
  SettingsIcon,
  ShieldIcon
} from './icons';

export interface DesktopSettings {
  global_summon_shortcut: string;
  quick_pick_shortcut: string;
  lock_shortcut: string;
  new_entry_shortcut: string;
  auto_lock_secs: number;
  clipboard_clear_secs: number;
  lock_on_screen_lock: boolean;
  lock_on_minimize: boolean;
  prevent_screen_capture: boolean;
  backup_before_save: boolean;
  max_domains_per_5s: number;
  launch_at_login: boolean;
  minimize_to_tray_on_close: boolean;
  start_minimized: boolean;
  gen_password_length: number;
  gen_include_symbols: boolean;
  gen_passphrase_words: number;
  gen_passphrase_separator: string;
  ssh_agent_enabled: boolean;
  ssh_agent_sync_system: boolean;
  ssh_agent_clear_on_lock: boolean;
  auto_check_updates: boolean;
}

export function isMacPlatform(): boolean {
  return (
    typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)
  );
}

export const DEFAULT_SETTINGS: DesktopSettings = {
  global_summon_shortcut: isMacPlatform() ? 'Control+Super+K' : 'Control+Alt+K',
  quick_pick_shortcut: 'CommandOrControl+K',
  lock_shortcut: 'CommandOrControl+Shift+L',
  new_entry_shortcut: 'CommandOrControl+N',
  auto_lock_secs: 300,
  clipboard_clear_secs: 20,
  lock_on_screen_lock: true,
  lock_on_minimize: false,
  prevent_screen_capture: true,
  backup_before_save: true,
  max_domains_per_5s: 3,
  launch_at_login: false,
  minimize_to_tray_on_close: true,
  start_minimized: false,
  gen_password_length: 24,
  gen_include_symbols: true,
  gen_passphrase_words: 6,
  gen_passphrase_separator: '-',
  ssh_agent_enabled: true,
  ssh_agent_sync_system: true,
  ssh_agent_clear_on_lock: true,
  auto_check_updates: true
};

type SettingsTab =
  | 'general'
  | 'security'
  | 'backup'
  | 'sync'
  | 'shortcuts'
  | 'browser'
  | 'cli'
  | 'generator';

const CODE_KEY_MAP: Record<string, string> = {
  Space: 'Space',
  Comma: ',',
  Period: '.',
  Slash: '/',
  Backquote: '`',
  Minus: '-',
  Equal: '=',
  BracketLeft: '[',
  BracketRight: ']',
  Backslash: '\\',
  Semicolon: ';',
  Quote: "'",
  Tab: 'Tab',
  Enter: 'Enter',
  Backspace: 'Backspace'
};

export function formatShortcutDisplay(shortcut: string): string {
  const trimmed = shortcut.trim();
  if (!trimmed) {
    return '未设置';
  }
  const mac = isMacPlatform();
  return trimmed
    .split('+')
    .map((part) => {
      switch (part) {
        case 'CommandOrControl':
        case 'CmdOrCtrl':
          return mac ? '⌘' : 'Ctrl';
        case 'Control':
        case 'Ctrl':
          return mac ? '⌃' : 'Ctrl';
        case 'Alt':
        case 'Option':
          return mac ? '⌥' : 'Alt';
        case 'Shift':
          return mac ? '⇧' : 'Shift';
        case 'Super':
        case 'Meta':
          return mac ? '⌘' : 'Win';
        case 'Space':
          return 'Space';
        default:
          return part.toUpperCase();
      }
    })
    .join(mac ? ' ' : '+');
}

function normalizeEventKey(code: string): string | null {
  if (code.startsWith('Key') && code.length === 4) {
    return code.slice(3).toUpperCase();
  }
  if (code.startsWith('Digit') && code.length === 6) {
    return code.slice(5);
  }
  if (/^F([1-9]|1[0-2])$/.test(code)) {
    return code;
  }
  return CODE_KEY_MAP[code] ?? null;
}

export function captureShortcutFromEvent(
  e: ReactKeyboardEvent<HTMLButtonElement>
): string | null {
  if (['Meta', 'Control', 'Alt', 'Shift'].includes(e.key)) {
    return null;
  }
  const mac = isMacPlatform();
  const primary = mac ? e.metaKey : e.ctrlKey;
  if (!primary && !e.altKey && !(mac && e.ctrlKey)) {
    return null;
  }
  const mainKey = normalizeEventKey(e.code);
  if (!mainKey) {
    return null;
  }
  const parts: string[] = [];
  if (primary) {
    parts.push('CommandOrControl');
  }
  if (mac && e.ctrlKey) {
    parts.push('Control');
  }
  if (e.altKey) {
    parts.push('Alt');
  }
  if (e.shiftKey) {
    parts.push('Shift');
  }
  parts.push(mainKey);
  return parts.join('+');
}

export function matchesShortcut(e: KeyboardEvent, shortcut: string): boolean {
  const trimmed = shortcut.trim();
  if (!trimmed) {
    return false;
  }
  const tokens = trimmed.split('+');
  const keyToken = tokens[tokens.length - 1];
  if (!keyToken) {
    return false;
  }
  const mods = new Set(tokens.slice(0, -1));
  const mac = isMacPlatform();
  const wantPrimary = mods.has('CommandOrControl') || mods.has('CmdOrCtrl');
  const wantCtrl = mods.has('Control') || mods.has('Ctrl');
  const wantAlt = mods.has('Alt') || mods.has('Option');
  const wantShift = mods.has('Shift');

  const actualPrimary = mac ? e.metaKey : e.ctrlKey;
  if (actualPrimary !== wantPrimary) {
    return false;
  }
  if (mac && e.ctrlKey !== wantCtrl) {
    return false;
  }
  if (!mac && !wantPrimary && e.ctrlKey !== wantCtrl) {
    return false;
  }
  if (e.altKey !== wantAlt || e.shiftKey !== wantShift) {
    return false;
  }
  const actualKey = normalizeEventKey(e.code);
  return actualKey !== null && actualKey.toUpperCase() === keyToken.toUpperCase();
}

interface ToggleRowProps {
  label: string;
  badge?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}

function ToggleRow({ label, badge, checked, disabled, onChange }: ToggleRowProps) {
  return (
    <div className="setting-row">
      <div className="setting-meta">
        <span className="setting-title">{label}</span>
        {badge && <span className="badge">{badge}</span>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        className={`toggle-switch ${checked ? 'on' : ''}`}
        onClick={() => onChange(!checked)}
      >
        <span className="toggle-knob" />
      </button>
    </div>
  );
}

interface ShortcutRowProps {
  label: string;
  tag: string;
  value: string;
  disabled?: boolean;
  onChange: (next: string) => void;
}

function ShortcutRecorderRow({ label, tag, value, disabled, onChange }: ShortcutRowProps) {
  const [recording, setRecording] = useState(false);

  return (
    <div className="setting-row">
      <div className="setting-meta">
        <span className="setting-title">{label}</span>
        <span className="badge">{tag}</span>
      </div>
      <div className="pill-row">
        <button
          type="button"
          className={`shortcut-recorder mono ${recording ? 'recording' : ''}`}
          disabled={disabled}
          aria-label={`录制${label}快捷键`}
          onClick={() => setRecording(true)}
          onBlur={() => setRecording(false)}
          onKeyDown={(e) => {
            if (!recording) {
              return;
            }
            e.preventDefault();
            e.stopPropagation();
            if (e.key === 'Escape') {
              setRecording(false);
              return;
            }
            if (e.key === 'Backspace' && !e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey) {
              setRecording(false);
              onChange('');
              return;
            }
            const captured = captureShortcutFromEvent(e);
            if (captured) {
              setRecording(false);
              onChange(captured);
            }
          }}
        >
          {recording ? '按下组合键 · Esc 取消' : formatShortcutDisplay(value)}
        </button>
        {value && (
          <button
            type="button"
            className="btn ghost compact-btn"
            disabled={disabled}
            onClick={() => onChange('')}
          >
            禁用
          </button>
        )}
      </div>
    </div>
  );
}

interface SettingsPageProps {
  settings: DesktopSettings;
  isTauri: boolean;
  dbPath: string;
  keyfilePath: string | null;
  sshAgentSocket: string;
  sshLoadedKeys: number;
  shortcutConflict: string | null;
  daemonUrl: string;
  token: string;
  circuitTripped: boolean;
  quickUnlockCount: number;
  browsers: BrowserIntegrationStatus[];
  cliStatus: CliAndSkillStatus | null;
  syncStatus: SyncStatusDto | null;
  backupStatus: BackupStatusDto | null;
  updateInfo: UpdateCheckResult | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  onSaveBackupConfig: (targets: BackupTargetConfig[], intervalMins: number) => Promise<void>;
  onRunBackup: () => Promise<BackupRunReport>;
  onPickBackupFolder: () => Promise<string | null>;
  onCheckUpdate: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
  onOpenReleasePage: (url: string) => Promise<void>;
  onSaveSettings: (next: DesktopSettings) => Promise<void>;
  onResetCircuit: () => Promise<void>;
  onClearQuickUnlock: () => Promise<void>;
  onClearSshKeys: () => Promise<void>;
  onSaveSync: (target: SyncTarget) => Promise<void>;
  onTestSync: (target: SyncTarget) => Promise<ConnectionProbe>;
  onRunSync: () => Promise<RemoteSyncResult>;
  onMountShare: (url: string) => Promise<void>;
  onToggleBrowser: (browserId: string, enabled: boolean, extId?: string) => Promise<void>;
  onInstallCli: () => Promise<void>;
  onUninstallCli: () => Promise<void>;
  onInstallSkill: () => Promise<void>;
  onPreviewPassword: (mode: 'password' | 'passphrase', s: DesktopSettings) => Promise<string>;
  onSaveConnection: (url: string, tok: string) => void;
  onOpenWizard: () => void;
  onCopyText: (text: string, label?: string) => Promise<void>;
}

const AUTO_LOCK_OPTIONS = [
  { secs: 60, label: '1 分钟' },
  { secs: 180, label: '3 分钟' },
  { secs: 300, label: '5 分钟' },
  { secs: 900, label: '15 分钟' },
  { secs: 1800, label: '30 分钟' },
  { secs: 3600, label: '60 分钟' }
];

const CLIPBOARD_OPTIONS = [
  { secs: 10, label: '10 秒' },
  { secs: 20, label: '20 秒' },
  { secs: 30, label: '30 秒' },
  { secs: 60, label: '60 秒' }
];

const DOMAIN_LIMIT_OPTIONS = [
  { limit: 3, label: '3 域名 / 5秒' },
  { limit: 5, label: '5 域名 / 5秒' },
  { limit: 10, label: '10 域名 / 5秒' }
];

const BACKUP_INTERVAL_OPTIONS = [
  { mins: 0, label: '关闭' },
  { mins: 15, label: '15 分钟' },
  { mins: 30, label: '30 分钟' },
  { mins: 60, label: '1 小时' },
  { mins: 360, label: '6 小时' }
];

const BACKUP_KEEP_OPTIONS = [
  { keep: 0, label: '不限' },
  { keep: 10, label: '10 份' },
  { keep: 30, label: '30 份' },
  { keep: 50, label: '50 份' }
];

const PASS_LENGTH_OPTIONS = [16, 20, 24, 32];
const WORD_COUNT_OPTIONS = [4, 5, 6, 8];
const SEP_OPTIONS = [
  { value: '-', label: '-' },
  { value: '_', label: '_' },
  { value: '.', label: '.' },
  { value: ' ', label: '空格' }
];

export function SettingsPage({
  settings,
  isTauri,
  dbPath,
  keyfilePath,
  sshAgentSocket,
  sshLoadedKeys,
  shortcutConflict,
  daemonUrl,
  token,
  circuitTripped,
  quickUnlockCount,
  browsers,
  cliStatus,
  syncStatus,
  backupStatus,
  updateInfo,
  checkingUpdate,
  installingUpdate,
  onSaveBackupConfig,
  onRunBackup,
  onPickBackupFolder,
  onCheckUpdate,
  onInstallUpdate,
  onOpenReleasePage,
  onSaveSettings,
  onResetCircuit,
  onClearQuickUnlock,
  onClearSshKeys,
  onSaveSync,
  onTestSync,
  onRunSync,
  onMountShare,
  onToggleBrowser,
  onInstallCli,
  onUninstallCli,
  onInstallSkill,
  onPreviewPassword,
  onSaveConnection,
  onOpenWizard,
  onCopyText
}: SettingsPageProps) {
  const [tab, setTab] = useState<SettingsTab>('general');
  const [saving, setSaving] = useState(false);
  const [customExtId, setCustomExtId] = useState('');
  const [draftUrl, setDraftUrl] = useState(daemonUrl);
  const [draftToken, setDraftToken] = useState(token);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [previewVal, setPreviewVal] = useState('');
  const [syncKind, setSyncKind] = useState<SyncTargetKind>(syncStatus?.kind ?? 'none');
  const [syncDraft, setSyncDraft] = useState<Record<string, string | number | boolean>>({});
  const [shareUrl, setShareUrl] = useState('');
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncNote, setSyncNote] = useState('');
  const [backupTargets, setBackupTargets] = useState<BackupTargetConfig[]>(
    backupStatus?.targets ?? []
  );
  const [backupInterval, setBackupInterval] = useState<number>(backupStatus?.interval_mins ?? 30);
  const [customBackupPath, setCustomBackupPath] = useState('');
  const [backupBusy, setBackupBusy] = useState(false);
  const [backupReport, setBackupReport] = useState<BackupRunReport | null>(
    backupStatus?.last_report ?? null
  );

  useEffect(() => {
    if (!backupStatus) {
      return;
    }
    setBackupTargets(backupStatus.targets);
    setBackupInterval(backupStatus.interval_mins);
    if (backupStatus.last_report) {
      setBackupReport(backupStatus.last_report);
    }
  }, [backupStatus]);

  useEffect(() => {
    if (!syncStatus) {
      return;
    }
    setSyncKind(syncStatus.kind);
    const t = syncStatus.target as unknown as Record<string, string | number | boolean>;
    setSyncDraft(t);
  }, [syncStatus]);

  function buildSyncTarget(): SyncTarget {
    const str = (k: string, fb = '') => String(syncDraft[k] ?? fb);
    const bool = (k: string, fb = false) => Boolean(syncDraft[k] ?? fb);
    switch (syncKind) {
      case 'none':
        return { kind: 'none' };
      case 'local_mirror':
        return { kind: 'local_mirror', path: str('path') };
      case 'webdav':
        return {
          kind: 'webdav',
          url: str('url'),
          username: str('username'),
          password: str('password'),
          bearer_token: str('bearer_token'),
          allow_insecure_http: bool('allow_insecure_http', false)
        };
      case 's3':
        return {
          kind: 's3',
          endpoint: str('endpoint'),
          region: str('region', 'auto'),
          bucket: str('bucket'),
          key: str('key', 'WirePass.kdbx'),
          access_key_id: str('access_key_id'),
          secret_access_key: str('secret_access_key'),
          session_token: str('session_token'),
          path_style: bool('path_style', true),
          allow_insecure_http: bool('allow_insecure_http', false)
        };
      case 'onedrive':
        return {
          kind: 'onedrive',
          remote_path: str('remote_path', 'WirePass.kdbx'),
          client_id: str('client_id'),
          access_token: str('access_token'),
          refresh_token: str('refresh_token'),
          api_base_url: str('api_base_url')
        };
      case 'google_drive':
        return {
          kind: 'google_drive',
          file_name: str('file_name', 'WirePass.kdbx'),
          folder_id: str('folder_id'),
          client_id: str('client_id'),
          access_token: str('access_token'),
          refresh_token: str('refresh_token'),
          api_base_url: str('api_base_url')
        };
      case 'dropbox':
        return {
          kind: 'dropbox',
          remote_path: str('remote_path', '/WirePass.kdbx'),
          client_id: str('client_id'),
          access_token: str('access_token'),
          refresh_token: str('refresh_token'),
          content_base_url: str('content_base_url'),
          api_base_url: str('api_base_url')
        };
      case 'sftp':
        return {
          kind: 'sftp',
          host: str('host'),
          port: Number(syncDraft['port'] ?? 22) || 22,
          username: str('username'),
          remote_path: str('remote_path', '/WirePass.kdbx'),
          identity_file: str('identity_file')
        };
    }
  }

  function setDraftField(key: string, value: string | number | boolean) {
    setSyncDraft((prev) => ({ ...prev, [key]: value }));
  }

  async function commit(patch: Partial<DesktopSettings>) {
    setSaving(true);
    try {
      await onSaveSettings({ ...settings, ...patch });
    } finally {
      setSaving(false);
    }
  }

  async function handlePreview(mode: 'password' | 'passphrase') {
    const val = await onPreviewPassword(mode, settings);
    if (val) {
      setPreviewVal(val);
    }
  }

  const tabs: { id: SettingsTab; label: string }[] = [
    { id: 'general', label: '常规' },
    { id: 'security', label: '安全' },
    { id: 'backup', label: '多云备份' },
    { id: 'sync', label: '远程连接' },
    { id: 'shortcuts', label: '快捷键' },
    { id: 'browser', label: '浏览器' },
    { id: 'cli', label: '命令行' },
    { id: 'generator', label: '密码生成' }
  ];

  async function commitBackup(nextTargets: BackupTargetConfig[], nextInterval: number) {
    setBackupTargets(nextTargets);
    setBackupInterval(nextInterval);
    setBackupBusy(true);
    try {
      await onSaveBackupConfig(nextTargets, nextInterval);
    } finally {
      setBackupBusy(false);
    }
  }

  function appendWirepassFolder(baseDir: string): string {
    const cleaned = baseDir.replace(/[/\\]+$/, '');
    if (cleaned.toLowerCase().endsWith('/wirepass') || cleaned.toLowerCase().endsWith('\\wirepass')) {
      return cleaned;
    }
    const sep = cleaned.includes('\\') && !cleaned.includes('/') ? '\\' : '/';
    return `${cleaned}${sep}wirepass`;
  }

  function addBackupTarget(pathStr: string, label: string) {
    const trimmed = pathStr.trim().replace(/[/\\]+$/, '');
    if (!trimmed) {
      return;
    }
    if (backupTargets.some((t) => t.path === trimmed)) {
      return;
    }
    const next: BackupTargetConfig[] = [
      ...backupTargets,
      {
        path: trimmed,
        enabled: true,
        label: label || trimmed.split(/[/\\]/).filter(Boolean).pop() || '备份目录',
        max_keep: 0
      }
    ];
    void commitBackup(next, backupInterval);
  }

  const dbParentDir = dbPath.replace(/[/\\][^/\\]+$/, '').replace(/[/\\]+$/, '');

  return (
    <section className="settings-page" aria-label="应用设置">
      <div className="settings-container">
        <div className="settings-tabs" role="tablist" aria-label="设置分类">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={`settings-tab ${tab === t.id ? 'active' : ''}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === 'general' && (
          <>
            <div className="panel">
              <div className="title-with-icon">
                <SettingsIcon size={16} />
                <h2>常规与窗口</h2>
              </div>
              <div className="setting-list">
                <ToggleRow
                  label="开机自动启动"
                  checked={settings.launch_at_login}
                  disabled={saving}
                  onChange={(v) => void commit({ launch_at_login: v })}
                />
                <ToggleRow
                  label="关闭窗口时最小化到菜单栏"
                  checked={settings.minimize_to_tray_on_close}
                  disabled={saving}
                  onChange={(v) => void commit({ minimize_to_tray_on_close: v })}
                />
                <ToggleRow
                  label="启动时隐藏窗口"
                  checked={settings.start_minimized}
                  disabled={saving}
                  onChange={(v) => void commit({ start_minimized: v })}
                />
                <ToggleRow
                  label="防截屏与录屏"
                  checked={settings.prevent_screen_capture}
                  disabled={saving}
                  onChange={(v) => void commit({ prevent_screen_capture: v })}
                />
                <ToggleRow
                  label="保存前自动备份"
                  checked={settings.backup_before_save}
                  disabled={saving}
                  onChange={(v) => void commit({ backup_before_save: v })}
                />
                <ToggleRow
                  label="自动检查更新"
                  checked={settings.auto_check_updates}
                  disabled={saving}
                  onChange={(v) => void commit({ auto_check_updates: v })}
                />
              </div>
            </div>

            {isTauri && (
              <div className="panel">
                <div className="section-head">
                  <div className="title-with-icon">
                    <RefreshIcon size={16} />
                    <h2>软件更新</h2>
                  </div>
                  <span className={`badge ${updateInfo?.update_available ? 'warn' : 'ok'}`}>
                    {updateInfo
                      ? updateInfo.update_available
                        ? `可更新 v${updateInfo.latest_version}`
                        : `v${updateInfo.current_version} 最新`
                      : 'v0.2.4'}
                  </span>
                </div>
                <div className="pill-row">
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    disabled={checkingUpdate || installingUpdate}
                    onClick={() => void onCheckUpdate()}
                  >
                    <RefreshIcon size={13} />
                    <span>{checkingUpdate ? '检查中…' : '检查更新'}</span>
                  </button>
                  {updateInfo?.update_available && updateInfo.download_url && (
                    <button
                      type="button"
                      className="btn primary compact-btn"
                      disabled={installingUpdate}
                      onClick={() => void onInstallUpdate()}
                    >
                      <span>{installingUpdate ? '正在下载校验…' : '立即更新'}</span>
                    </button>
                  )}
                  {updateInfo?.update_available && (
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      onClick={() => void onOpenReleasePage(updateInfo.release_url)}
                    >
                      <span>发布页</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FolderIcon size={16} />
                  <h2>当前数据库</h2>
                </div>
                <button type="button" className="btn ghost compact-btn" onClick={onOpenWizard}>
                  <CompassIcon size={14} />
                  <span>切换或新建</span>
                </button>
              </div>
              <code className="code-box mono">{dbPath || '未打开数据库'}</code>
              {keyfilePath && (
                <div className="field-group">
                  <span className="field-label">密钥文件</span>
                  <code className="code-box mono">{keyfilePath}</code>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <SettingsIcon size={15} />
                  <h2>本地服务连接</h2>
                </div>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => {
                    setDraftUrl(daemonUrl);
                    setDraftToken(token);
                    setShowAdvanced((v) => !v);
                  }}
                >
                  {showAdvanced ? '收起' : '展开'}
                </button>
              </div>
              {showAdvanced && (
                <div className="form-grid">
                  <div className="field-group">
                    <label className="field-label" htmlFor="set-url">
                      服务地址
                    </label>
                    <input
                      id="set-url"
                      className="input mono"
                      value={draftUrl}
                      onChange={(e) => setDraftUrl(e.target.value)}
                    />
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="set-tok">
                      访问令牌
                    </label>
                    <input
                      id="set-tok"
                      className="input mono"
                      type="password"
                      value={draftToken}
                      onChange={(e) => setDraftToken(e.target.value)}
                    />
                  </div>
                  <div className="form-actions">
                    <button
                      type="button"
                      className="btn primary"
                      onClick={() => onSaveConnection(draftUrl.trim(), draftToken.trim())}
                    >
                      保存并重连
                    </button>
                  </div>
                </div>
              )}
            </div>
          </>
        )}

        {tab === 'security' && (
          <div className="panel">
            <div className="title-with-icon">
              <ShieldIcon size={16} />
              <h2>锁定与剪贴板</h2>
            </div>

            <div className="setting-block">
              <span className="field-label">无操作自动上锁</span>
              <div className="choice-row">
                {AUTO_LOCK_OPTIONS.map((opt) => (
                  <button
                    key={opt.secs}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.auto_lock_secs === opt.secs ? 'active choice' : ''}`}
                    onClick={() => void commit({ auto_lock_secs: opt.secs })}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-list">
              <ToggleRow
                label="锁屏或休眠时自动上锁"
                checked={settings.lock_on_screen_lock}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_screen_lock: v })}
              />
              <ToggleRow
                label="隐藏窗口时立即上锁"
                checked={settings.lock_on_minimize}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_minimize: v })}
              />
              <ToggleRow
                label="锁定时清理 SSH 密钥"
                checked={settings.ssh_agent_clear_on_lock}
                disabled={saving}
                onChange={(v) => void commit({ ssh_agent_clear_on_lock: v })}
              />
              <div className="setting-row">
                <div className="setting-meta">
                  <span className="setting-title">生物识别快速解锁</span>
                  <span className="badge ok">{quickUnlockCount} 个已就绪</span>
                </div>
                {quickUnlockCount > 0 && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onClearQuickUnlock()}
                  >
                    清除缓存
                  </button>
                )}
              </div>
            </div>

            <div className="setting-block">
              <span className="field-label">复制后自动清空剪贴板</span>
              <div className="choice-row">
                {CLIPBOARD_OPTIONS.map((opt) => (
                  <button
                    key={opt.secs}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.clipboard_clear_secs === opt.secs ? 'active choice' : ''}`}
                    onClick={() => void commit({ clipboard_clear_secs: opt.secs })}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {tab === 'backup' && (
          <>
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FolderIcon size={16} />
                  <h2>多云备份</h2>
                </div>
                <div className="pill-row">
                  <span className={`badge ${backupTargets.some((t) => t.enabled) ? 'ok' : ''}`}>
                    {backupTargets.filter((t) => t.enabled).length} 个启用
                  </span>
                  <button
                    type="button"
                    className="btn primary compact-btn"
                    disabled={backupBusy || !backupTargets.some((t) => t.enabled)}
                    onClick={() => {
                      setBackupBusy(true);
                      void onRunBackup()
                        .then((rep) => setBackupReport(rep))
                        .finally(() => setBackupBusy(false));
                    }}
                  >
                    <RefreshIcon size={13} />
                    <span>{backupBusy ? '备份中…' : '立即备份'}</span>
                  </button>
                </div>
              </div>

              <div className="setting-block">
                <span className="field-label">定时自动备份</span>
                <div className="choice-row">
                  {BACKUP_INTERVAL_OPTIONS.map((opt) => (
                    <button
                      key={opt.mins}
                      type="button"
                      disabled={backupBusy}
                      className={`seg-btn ${backupInterval === opt.mins ? 'active choice' : ''}`}
                      onClick={() => void commitBackup(backupTargets, opt.mins)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {backupStatus && backupStatus.cloud_folders.length > 0 && (
                <div className="setting-block">
                  <span className="field-label">发现的网盘目录</span>
                  <div className="choice-row">
                    {backupStatus.cloud_folders.map((folder) => {
                      const targetPath = appendWirepassFolder(folder.path);
                      const isPrimary =
                        dbParentDir.length > 0 &&
                        targetPath.toLowerCase() === dbParentDir.toLowerCase();
                      const added = backupTargets.some((t) => t.path === targetPath);
                      if (isPrimary) {
                        return null;
                      }
                      return (
                        <button
                          key={folder.path}
                          type="button"
                          disabled={backupBusy || added}
                          className={`seg-btn ${added ? 'active choice' : ''}`}
                          onClick={() => addBackupTarget(targetPath, folder.label)}
                        >
                          {added ? `已添加 ${folder.label}` : `+ ${folder.label}`}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="input-row">
                <input
                  className="input mono"
                  placeholder="输入备份目录路径"
                  value={customBackupPath}
                  onChange={(e) => setCustomBackupPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && customBackupPath.trim()) {
                      addBackupTarget(customBackupPath, '');
                      setCustomBackupPath('');
                    }
                  }}
                />
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  disabled={backupBusy || !customBackupPath.trim()}
                  onClick={() => {
                    addBackupTarget(customBackupPath, '');
                    setCustomBackupPath('');
                  }}
                >
                  添加
                </button>
                {isTauri && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    disabled={backupBusy}
                    onClick={() =>
                      void onPickBackupFolder().then((picked) => {
                        if (picked) {
                          addBackupTarget(picked, '');
                        }
                      })
                    }
                  >
                    选择目录
                  </button>
                )}
              </div>

              <div className="card-list">
                {backupTargets.length === 0 ? (
                  <div className="empty-box">未添加备份目录</div>
                ) : (
                  backupTargets.map((item, idx) => (
                    <div key={item.path} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{item.label || '备份目录'}</span>
                        <span className="entry-sub mono">{item.path}</span>
                      </div>
                      <div className="pill-row">
                        <select
                          aria-label={`${item.label}保留份数`}
                          className="input"
                          style={{ width: 'auto', padding: '4px 8px', fontSize: '12px' }}
                          value={item.max_keep}
                          disabled={backupBusy}
                          onChange={(e) => {
                            const maxKeep = Number(e.target.value) || 0;
                            const next = backupTargets.map((t, i) =>
                              i === idx ? { ...t, max_keep: maxKeep } : t
                            );
                            void commitBackup(next, backupInterval);
                          }}
                        >
                          {BACKUP_KEEP_OPTIONS.map((opt) => (
                            <option key={opt.keep} value={opt.keep}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={item.enabled}
                          aria-label={`启用 ${item.label}`}
                          disabled={backupBusy}
                          className={`toggle-switch ${item.enabled ? 'on' : ''}`}
                          onClick={() => {
                            const next = backupTargets.map((t, i) =>
                              i === idx ? { ...t, enabled: !t.enabled } : t
                            );
                            void commitBackup(next, backupInterval);
                          }}
                        >
                          <span className="toggle-knob" />
                        </button>
                        <button
                          type="button"
                          className="btn danger-ghost compact-btn"
                          disabled={backupBusy}
                          onClick={() => {
                            const next = backupTargets.filter((_, i) => i !== idx);
                            void commitBackup(next, backupInterval);
                          }}
                        >
                          移除
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {backupReport && backupReport.results.length > 0 && (
              <div className="panel">
                <div className="section-head">
                  <h3>最近备份记录</h3>
                  <span className="badge mono">{backupReport.timestamp}</span>
                </div>
                <div className="card-list">
                  {backupReport.results.map((r) => (
                    <div key={`${r.path}-${r.backup_file ?? r.status}`} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{r.label}</span>
                        <span className="entry-sub mono">
                          {r.backup_file ?? r.error ?? r.path}
                        </span>
                      </div>
                      <span
                        className={`badge ${
                          r.status === 'copied' || r.status === 'unchanged' ? 'ok' : 'danger'
                        }`}
                      >
                        {r.status === 'copied'
                          ? '已备份'
                          : r.status === 'unchanged'
                            ? '无变更'
                            : r.status === 'missing'
                              ? '未挂载'
                              : '失败'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}

        {tab === 'sync' && (
          <>
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <RefreshIcon size={16} />
                  <h2>远程连接</h2>
                </div>
                <span className={`badge ${syncStatus?.enabled ? 'ok' : ''}`}>
                  {syncStatus?.enabled ? syncStatus.kind.toUpperCase() : '未启用'}
                </span>
              </div>

              <div className="choice-row">
                {(
                  [
                    ['none', '关闭'],
                    ['webdav', 'WebDAV'],
                    ['s3', 'S3'],
                    ['onedrive', 'OneDrive'],
                    ['google_drive', 'Google Drive'],
                    ['dropbox', 'Dropbox'],
                    ['sftp', 'SFTP'],
                    ['local_mirror', '镜像目录']
                  ] as [SyncTargetKind, string][]
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={`seg-btn ${syncKind === id ? 'active choice' : ''}`}
                    onClick={() => {
                      setSyncKind(id);
                      setSyncNote('');
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {syncKind === 'webdav' && (
                <div className="form-grid">
                  <div className="field-group">
                    <label className="field-label" htmlFor="dav-url">
                      地址
                    </label>
                    <input
                      id="dav-url"
                      className="input mono"
                      placeholder="https://dav.example.com/WirePass.kdbx"
                      value={String(syncDraft['url'] ?? '')}
                      onChange={(e) => setDraftField('url', e.target.value)}
                    />
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="dav-user">
                        用户名
                      </label>
                      <input
                        id="dav-user"
                        className="input"
                        value={String(syncDraft['username'] ?? '')}
                        onChange={(e) => setDraftField('username', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="dav-pass">
                        密码
                      </label>
                      <input
                        id="dav-pass"
                        type="password"
                        className="input"
                        value={String(syncDraft['password'] ?? '')}
                        onChange={(e) => setDraftField('password', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="dav-tok">
                      Bearer 令牌
                    </label>
                    <input
                      id="dav-tok"
                      type="password"
                      className="input mono"
                      placeholder="留空则使用账号密码"
                      value={String(syncDraft['bearer_token'] ?? '')}
                      onChange={(e) => setDraftField('bearer_token', e.target.value)}
                    />
                  </div>
                  <div className="setting-list">
                    <ToggleRow
                      label="允许局域网 HTTP"
                      checked={Boolean(syncDraft['allow_insecure_http'] ?? false)}
                      onChange={(v) => setDraftField('allow_insecure_http', v)}
                    />
                  </div>
                </div>
              )}

              {syncKind === 's3' && (
                <div className="form-grid">
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-ep">
                        Endpoint
                      </label>
                      <input
                        id="s3-ep"
                        className="input mono"
                        placeholder="https://s3.amazonaws.com"
                        value={String(syncDraft['endpoint'] ?? '')}
                        onChange={(e) => setDraftField('endpoint', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-reg">
                        Region
                      </label>
                      <input
                        id="s3-reg"
                        className="input mono"
                        placeholder="auto"
                        value={String(syncDraft['region'] ?? 'auto')}
                        onChange={(e) => setDraftField('region', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-bucket">
                        Bucket
                      </label>
                      <input
                        id="s3-bucket"
                        className="input mono"
                        value={String(syncDraft['bucket'] ?? '')}
                        onChange={(e) => setDraftField('bucket', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-key">
                        对象路径
                      </label>
                      <input
                        id="s3-key"
                        className="input mono"
                        placeholder="WirePass.kdbx"
                        value={String(syncDraft['key'] ?? 'WirePass.kdbx')}
                        onChange={(e) => setDraftField('key', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-ak">
                        Access Key ID
                      </label>
                      <input
                        id="s3-ak"
                        className="input mono"
                        value={String(syncDraft['access_key_id'] ?? '')}
                        onChange={(e) => setDraftField('access_key_id', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-sk">
                        Secret Access Key
                      </label>
                      <input
                        id="s3-sk"
                        type="password"
                        className="input mono"
                        value={String(syncDraft['secret_access_key'] ?? '')}
                        onChange={(e) => setDraftField('secret_access_key', e.target.value)}
                      />
                    </div>
                  </div>
                </div>
              )}

              {(syncKind === 'onedrive' || syncKind === 'google_drive' || syncKind === 'dropbox') && (
                <div className="form-grid">
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="cloud-path">
                        {syncKind === 'google_drive' ? '文件名' : '远程路径'}
                      </label>
                      <input
                        id="cloud-path"
                        className="input mono"
                        placeholder={syncKind === 'dropbox' ? '/WirePass.kdbx' : 'WirePass.kdbx'}
                        value={String(
                          syncKind === 'google_drive'
                            ? syncDraft['file_name'] ?? 'WirePass.kdbx'
                            : syncDraft['remote_path'] ??
                                (syncKind === 'dropbox' ? '/WirePass.kdbx' : 'WirePass.kdbx')
                        )}
                        onChange={(e) =>
                          setDraftField(
                            syncKind === 'google_drive' ? 'file_name' : 'remote_path',
                            e.target.value
                          )
                        }
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="cloud-cid">
                        Client ID
                      </label>
                      <input
                        id="cloud-cid"
                        className="input mono"
                        value={String(syncDraft['client_id'] ?? '')}
                        onChange={(e) => setDraftField('client_id', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="cloud-at">
                      Access Token
                    </label>
                    <input
                      id="cloud-at"
                      type="password"
                      className="input mono"
                      value={String(syncDraft['access_token'] ?? '')}
                      onChange={(e) => setDraftField('access_token', e.target.value)}
                    />
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="cloud-rt">
                      Refresh Token
                    </label>
                    <input
                      id="cloud-rt"
                      type="password"
                      className="input mono"
                      value={String(syncDraft['refresh_token'] ?? '')}
                      onChange={(e) => setDraftField('refresh_token', e.target.value)}
                    />
                  </div>
                </div>
              )}

              {syncKind === 'sftp' && (
                <div className="form-grid">
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-host">
                        主机
                      </label>
                      <input
                        id="sftp-host"
                        className="input mono"
                        placeholder="nas.local"
                        value={String(syncDraft['host'] ?? '')}
                        onChange={(e) => setDraftField('host', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-port">
                        端口
                      </label>
                      <input
                        id="sftp-port"
                        type="number"
                        className="input mono"
                        value={Number(syncDraft['port'] ?? 22)}
                        onChange={(e) => setDraftField('port', Number(e.target.value))}
                      />
                    </div>
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-user">
                        用户名
                      </label>
                      <input
                        id="sftp-user"
                        className="input"
                        value={String(syncDraft['username'] ?? '')}
                        onChange={(e) => setDraftField('username', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-id">
                        私钥路径
                      </label>
                      <input
                        id="sftp-id"
                        className="input mono"
                        placeholder="~/.ssh/id_ed25519"
                        value={String(syncDraft['identity_file'] ?? '')}
                        onChange={(e) => setDraftField('identity_file', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="sftp-path">
                      远程路径
                    </label>
                    <input
                      id="sftp-path"
                      className="input mono"
                      placeholder="/volume1/sync/WirePass.kdbx"
                      value={String(syncDraft['remote_path'] ?? '/WirePass.kdbx')}
                      onChange={(e) => setDraftField('remote_path', e.target.value)}
                    />
                  </div>
                </div>
              )}

              {syncKind === 'local_mirror' && (
                <div className="field-group">
                  <label className="field-label" htmlFor="mir-path">
                    目标路径
                  </label>
                  <input
                    id="mir-path"
                    className="input mono"
                    placeholder="/Volumes/NAS/WirePass.kdbx"
                    value={String(syncDraft['path'] ?? '')}
                    onChange={(e) => setDraftField('path', e.target.value)}
                  />
                </div>
              )}

              <div className="pill-row">
                {syncKind !== 'none' && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    disabled={syncBusy}
                    onClick={() => {
                      setSyncBusy(true);
                      setSyncNote('');
                      void onTestSync(buildSyncTarget())
                        .then((p) =>
                          setSyncNote(
                            p.reachable
                              ? p.remote_exists
                                ? '连接正常，远端文件已存在'
                                : '连接正常，首次同步将上传'
                              : '无法访问目标'
                          )
                        )
                        .catch((err) =>
                          setSyncNote(err instanceof Error ? err.message : '连接失败')
                        )
                        .finally(() => setSyncBusy(false));
                    }}
                  >
                    测试连接
                  </button>
                )}
                <button
                  type="button"
                  className="btn primary compact-btn"
                  disabled={syncBusy}
                  onClick={() => {
                    setSyncBusy(true);
                    setSyncNote('');
                    void onSaveSync(buildSyncTarget())
                      .then(() => setSyncNote('已保存同步配置'))
                      .catch((err) => setSyncNote(err instanceof Error ? err.message : '保存失败'))
                      .finally(() => setSyncBusy(false));
                  }}
                >
                  保存配置
                </button>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  disabled={syncBusy}
                  onClick={() => {
                    setSyncBusy(true);
                    setSyncNote('');
                    void onRunSync()
                      .then((r) =>
                        setSyncNote(
                          `${r.action} · 新增 ${r.entries_added} 更新 ${r.entries_updated} 删除 ${r.entries_deleted}`
                        )
                      )
                      .catch((err) => setSyncNote(err instanceof Error ? err.message : '同步失败'))
                      .finally(() => setSyncBusy(false));
                  }}
                >
                  <RefreshIcon size={13} />
                  <span>立即同步</span>
                </button>
              </div>
              {syncNote && <span className="entry-sub mono">{syncNote}</span>}
            </div>

            <div className="panel">
              <div className="title-with-icon">
                <FolderIcon size={16} />
                <h2>网盘与共享目录</h2>
              </div>
              <div className="chip-row">
                {(syncStatus?.cloud_folders ?? []).length === 0 ? (
                  <span className="badge">未检测到本地网盘目录</span>
                ) : (
                  (syncStatus?.cloud_folders ?? []).map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      className="dir-chip"
                      title={f.path}
                      onClick={() => {
                        setSyncKind('local_mirror');
                        setDraftField('path', `${f.path.replace(/[/\\]+$/, '')}/WirePass.kdbx`);
                      }}
                    >
                      <FolderIcon size={12} />
                      <span>{f.label}</span>
                    </button>
                  ))
                )}
              </div>
              {isTauri && (
                <div className="input-row">
                  <input
                    className="input mono"
                    placeholder="smb://nas.local/share"
                    value={shareUrl}
                    onChange={(e) => setShareUrl(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() => {
                      if (!shareUrl.trim()) return;
                      void onMountShare(shareUrl.trim())
                        .then(() => setSyncNote('已请求系统挂载共享目录'))
                        .catch((err) =>
                          setSyncNote(typeof err === 'string' ? err : '挂载失败')
                        );
                    }}
                  >
                    挂载
                  </button>
                </div>
              )}
            </div>
          </>
        )}

        {tab === 'shortcuts' && (
          <div className="panel">
            <div className="section-head">
              <div className="title-with-icon">
                <KeyIcon size={16} />
                <h2>快捷键</h2>
              </div>
              <button
                type="button"
                className="btn ghost compact-btn"
                disabled={saving}
                onClick={() =>
                  void commit({
                    global_summon_shortcut: DEFAULT_SETTINGS.global_summon_shortcut,
                    quick_pick_shortcut: DEFAULT_SETTINGS.quick_pick_shortcut,
                    lock_shortcut: DEFAULT_SETTINGS.lock_shortcut,
                    new_entry_shortcut: DEFAULT_SETTINGS.new_entry_shortcut
                  })
                }
              >
                恢复默认
              </button>
            </div>

            {shortcutConflict && (
              <div className="alert" role="alert">
                {shortcutConflict}
              </div>
            )}

            <div className="setting-list">
              <ShortcutRecorderRow
                label="全局呼出"
                tag={isTauri ? '全局' : '桌面端'}
                value={settings.global_summon_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ global_summon_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="快速搜索"
                tag="应用内"
                value={settings.quick_pick_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ quick_pick_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="新建条目"
                tag="应用内"
                value={settings.new_entry_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ new_entry_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="立即锁定"
                tag="应用内"
                value={settings.lock_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ lock_shortcut: v })}
              />
            </div>
          </div>
        )}

        {tab === 'browser' && (
          <div className="panel">
            <div className="title-with-icon">
              <GlobeIcon size={16} />
              <h2>浏览器集成</h2>
            </div>

            <div className="setting-list">
              {browsers.map((b) => (
                <div key={b.id} className="setting-row">
                  <div className="browser-meta">
                    <div className="setting-meta">
                      <span className="setting-title">{b.name}</span>
                      <span className={`badge ${b.enabled ? 'ok' : ''}`}>
                        {b.enabled ? '已启用' : '未启用'}
                      </span>
                    </div>
                    <span className="entry-sub mono">{b.manifest_path}</span>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={b.enabled}
                    aria-label={`启用 ${b.name} 集成`}
                    className={`toggle-switch ${b.enabled ? 'on' : ''}`}
                    onClick={() => void onToggleBrowser(b.id, !b.enabled, customExtId.trim() || undefined)}
                  >
                    <span className="toggle-knob" />
                  </button>
                </div>
              ))}
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="ext-id">
                自定义扩展 ID
              </label>
              <input
                id="ext-id"
                className="input mono"
                placeholder="留空使用默认扩展 ID"
                value={customExtId}
                onChange={(e) => setCustomExtId(e.target.value)}
              />
            </div>

            <div className="setting-block">
              <div className="section-head">
                <span className="field-label">异常请求熔断阈值</span>
                {circuitTripped && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onResetCircuit()}
                  >
                    解除熔断
                  </button>
                )}
              </div>
              <div className="choice-row">
                {DOMAIN_LIMIT_OPTIONS.map((opt) => (
                  <button
                    key={opt.limit}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.max_domains_per_5s === opt.limit ? 'active choice' : ''}`}
                    onClick={() => void commit({ max_domains_per_5s: opt.limit })}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {tab === 'cli' && (
          <>
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <BotIcon size={16} />
                  <h2>wirepass 命令行</h2>
                </div>
                <span className={`badge ${cliStatus?.cli_installed ? 'ok' : ''}`}>
                  {cliStatus?.cli_installed ? '已安装' : '未安装'}
                </span>
              </div>

              <div className="cmd-bar">
                <code className="mono">{cliStatus?.cli_path || '/usr/local/bin/wirepass'}</code>
                <div className="pill-row">
                  <button
                    type="button"
                    className="btn primary compact-btn"
                    onClick={() => void onInstallCli()}
                  >
                    {cliStatus?.cli_installed ? '重新安装' : '安装到 PATH'}
                  </button>
                  {cliStatus?.cli_installed && (
                    <button
                      type="button"
                      className="btn danger-ghost compact-btn"
                      onClick={() => void onUninstallCli()}
                    >
                      卸载
                    </button>
                  )}
                </div>
              </div>

              <pre className="code-box mono">{`wirepass status
wirepass unlock
wirepass list --ai-only
wirepass run --env API_KEY="wp://AI 凭证/OpenAI" -- curl https://api.openai.com/v1/models`}</pre>
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <ShieldIcon size={16} />
                  <h2>AI 技能</h2>
                </div>
                <span className={`badge ${cliStatus?.skill_installed ? 'ok' : ''}`}>
                  {cliStatus?.skill_installed ? '已安装' : '未安装'}
                </span>
              </div>

              <div className="pill-row">
                <button
                  type="button"
                  className="btn primary compact-btn"
                  onClick={() => void onInstallSkill()}
                >
                  <CheckIcon size={13} />
                  <span>安装到 Agent 目录</span>
                </button>
                {cliStatus?.skill_content && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() =>
                      void onCopyText(cliStatus.skill_content, '已复制 SKILL.md 全文')
                    }
                  >
                    <CopyIcon size={13} />
                    <span>复制 SKILL.md</span>
                  </button>
                )}
              </div>

              {cliStatus && cliStatus.skill_paths.length > 0 && (
                <code className="code-box mono">{cliStatus.skill_paths.join('\n')}</code>
              )}
            </div>

            <div className="panel">
              <div className="title-with-icon">
                <KeyIcon size={16} />
                <h2>SSH 密钥代理</h2>
              </div>
              <div className="setting-list">
                <ToggleRow
                  label="自动同步到系统 SSH Agent"
                  badge={sshLoadedKeys > 0 ? `${sshLoadedKeys} 个已加载` : undefined}
                  checked={settings.ssh_agent_sync_system}
                  disabled={saving}
                  onChange={(v) => void commit({ ssh_agent_sync_system: v })}
                />
                <ToggleRow
                  label="锁定时清理 SSH 密钥"
                  checked={settings.ssh_agent_clear_on_lock}
                  disabled={saving}
                  onChange={(v) => void commit({ ssh_agent_clear_on_lock: v })}
                />
                {sshLoadedKeys > 0 && (
                  <div className="setting-row">
                    <div className="setting-meta">
                      <span className="setting-title">已加载到系统代理</span>
                      <span className="badge ok">{sshLoadedKeys} 个密钥</span>
                    </div>
                    <button
                      type="button"
                      className="btn danger-ghost compact-btn"
                      onClick={() => void onClearSshKeys()}
                    >
                      立即清理
                    </button>
                  </div>
                )}
                <ToggleRow
                  label="启用独立代理"
                  badge="重启生效"
                  checked={settings.ssh_agent_enabled}
                  disabled={saving}
                  onChange={(v) => void commit({ ssh_agent_enabled: v })}
                />
              </div>
              {sshAgentSocket && (
                <div className="cmd-bar">
                  <code className="mono">{`export SSH_AUTH_SOCK="${sshAgentSocket}"`}</code>
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() =>
                      void onCopyText(
                        `export SSH_AUTH_SOCK="${sshAgentSocket}"`,
                        '已复制 SSH_AUTH_SOCK 命令'
                      )
                    }
                  >
                    <CopyIcon size={13} />
                    <span>复制</span>
                  </button>
                </div>
              )}
            </div>
          </>
        )}

        {tab === 'generator' && (
          <div className="panel">
            <div className="title-with-icon">
              <LockIcon size={16} />
              <h2>密码生成</h2>
            </div>

            <div className="setting-block">
              <span className="field-label">随机密码长度</span>
              <div className="choice-row">
                {PASS_LENGTH_OPTIONS.map((len) => (
                  <button
                    key={len}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.gen_password_length === len ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_password_length: len })}
                  >
                    {len} 位
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-list">
              <ToggleRow
                label="包含特殊符号"
                checked={settings.gen_include_symbols}
                disabled={saving}
                onChange={(v) => void commit({ gen_include_symbols: v })}
              />
            </div>

            <div className="setting-block">
              <span className="field-label">词组词数</span>
              <div className="choice-row">
                {WORD_COUNT_OPTIONS.map((w) => (
                  <button
                    key={w}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.gen_passphrase_words === w ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_passphrase_words: w })}
                  >
                    {w} 词
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-block">
              <span className="field-label">词组分隔符</span>
              <div className="choice-row">
                {SEP_OPTIONS.map((sep) => (
                  <button
                    key={sep.value}
                    type="button"
                    disabled={saving}
                    className={`seg-btn mono ${settings.gen_passphrase_separator === sep.value ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_passphrase_separator: sep.value })}
                  >
                    {sep.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="cmd-bar">
              <code className="mono">{previewVal || '点击右侧按当前规则试生成'}</code>
              <div className="pill-row">
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void handlePreview('password')}
                >
                  <RefreshIcon size={13} />
                  <span>试看密码</span>
                </button>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void handlePreview('passphrase')}
                >
                  <span>试看词组</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
