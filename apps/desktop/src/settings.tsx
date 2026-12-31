import { KeyboardEvent as ReactKeyboardEvent, useEffect, useRef, useState } from 'react';
import {
  BackupRunReport,
  BackupStatusDto,
  BackupTargetConfig,
  BrowserExtensionInstallResult,
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  CloudFolderInfo,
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
  ShieldIcon,
  WandIcon
} from './icons';
import { useI18n } from './i18n';
import { LanguagePref } from './locale';
import {
  computeUpdateProgressPercent,
  formatUpdateProgressMeta,
  resolveUpdateStageLabel,
  UpdateDownloadProgress
} from './updateHelpers';

export interface DesktopSettings {
  language: LanguagePref;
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
  language: 'system',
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

export function formatShortcutDisplay(shortcut: string, emptyLabel = 'Not set'): string {
  const trimmed = shortcut.trim();
  if (!trimmed) {
    return emptyLabel;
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
  const { t } = useI18n();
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
          aria-label={t(`录制${label}快捷键`, `Record ${label} shortcut`)}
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
          {recording
            ? t('按下组合键 · Esc 取消', 'Press shortcut · Esc to cancel')
            : formatShortcutDisplay(value, t('未设置', 'Not set'))}
        </button>
        {value && (
          <button
            type="button"
            className="btn ghost compact-btn"
            disabled={disabled}
            onClick={() => onChange('')}
          >
            {t('禁用', 'Disable')}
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
  updateProgress: UpdateDownloadProgress | null;
  onSaveBackupConfig: (targets: BackupTargetConfig[], intervalMins: number) => Promise<void>;
  onRunBackup: () => Promise<BackupRunReport>;
  onPickBackupFolder: () => Promise<string | null>;
  onScanCloudFolders: () => Promise<CloudFolderInfo[]>;
  onCheckUpdate: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
  onCancelUpdate: () => Promise<void>;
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
  onInstallBrowserExtension: (
    browserId: string,
    extId?: string
  ) => Promise<BrowserExtensionInstallResult | null>;
  onOpenFolder: (path: string) => Promise<void>;
  onOpenBrowserExtensionsPage: (browserId: string) => Promise<void>;
  onInstallCli: () => Promise<void>;
  onUninstallCli: () => Promise<void>;
  onInstallSkill: () => Promise<void>;
  onPreviewPassword: (mode: 'password' | 'passphrase', s: DesktopSettings) => Promise<string>;
  onSaveConnection: (url: string, tok: string) => void;
  onOpenWizard: () => void;
  onOpenPasswordGenerator: () => void;
  onCopyText: (text: string, label?: string) => Promise<void>;
}

const AUTO_LOCK_OPTIONS = [
  { secs: 60, zh: '1 分钟', en: '1 min' },
  { secs: 180, zh: '3 分钟', en: '3 min' },
  { secs: 300, zh: '5 分钟', en: '5 min' },
  { secs: 900, zh: '15 分钟', en: '15 min' },
  { secs: 1800, zh: '30 分钟', en: '30 min' },
  { secs: 3600, zh: '60 分钟', en: '60 min' }
];

const CLIPBOARD_OPTIONS = [
  { secs: 10, zh: '10 秒', en: '10 s' },
  { secs: 20, zh: '20 秒', en: '20 s' },
  { secs: 30, zh: '30 秒', en: '30 s' },
  { secs: 60, zh: '60 秒', en: '60 s' }
];

const DOMAIN_LIMIT_OPTIONS = [
  { limit: 3, zh: '3 域名 / 5秒', en: '3 domains / 5s' },
  { limit: 5, zh: '5 域名 / 5秒', en: '5 domains / 5s' },
  { limit: 10, zh: '10 域名 / 5秒', en: '10 domains / 5s' }
];

const BACKUP_INTERVAL_OPTIONS = [
  { mins: 0, zh: '关闭', en: 'Off' },
  { mins: 15, zh: '15 分钟', en: '15 min' },
  { mins: 30, zh: '30 分钟', en: '30 min' },
  { mins: 60, zh: '1 小时', en: '1 hr' },
  { mins: 360, zh: '6 小时', en: '6 hr' }
];

const BACKUP_KEEP_OPTIONS = [
  { keep: 0, zh: '不限', en: 'Unlimited' },
  { keep: 10, zh: '10 份', en: '10 copies' },
  { keep: 30, zh: '30 份', en: '30 copies' },
  { keep: 50, zh: '50 份', en: '50 copies' }
];

const PASS_LENGTH_OPTIONS = [16, 20, 24, 32];
const WORD_COUNT_OPTIONS = [4, 5, 6, 8];
const SEP_OPTIONS = [
  { value: '-', zh: '-', en: '-' },
  { value: '_', zh: '_', en: '_' },
  { value: '.', zh: '.', en: '.' },
  { value: ' ', zh: '空格', en: 'Space' }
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
  updateProgress,
  onSaveBackupConfig,
  onRunBackup,
  onPickBackupFolder,
  onScanCloudFolders,
  onCheckUpdate,
  onInstallUpdate,
  onCancelUpdate,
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
  onInstallBrowserExtension,
  onOpenFolder,
  onOpenBrowserExtensionsPage,
  onInstallCli,
  onUninstallCli,
  onInstallSkill,
  onPreviewPassword,
  onSaveConnection,
  onOpenWizard,
  onOpenPasswordGenerator,
  onCopyText
}: SettingsPageProps) {
  const { t, locale, pref, setPref } = useI18n();
  const [tab, setTab] = useState<SettingsTab>('general');
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);
  const [customExtId, setCustomExtId] = useState('');
  const [extInstallResult, setExtInstallResult] = useState<BrowserExtensionInstallResult | null>(
    null
  );
  const [installingExtFor, setInstallingExtFor] = useState<string | null>(null);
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
  const [cloudFolders, setCloudFolders] = useState<CloudFolderInfo[]>([]);
  const [cloudScanned, setCloudScanned] = useState(false);
  const [scanningCloud, setScanningCloud] = useState(false);
  const [backupReport, setBackupReport] = useState<BackupRunReport | null>(
    backupStatus?.last_report ?? null
  );

  async function handleScanCloudFolders() {
    setScanningCloud(true);
    try {
      const folders = await onScanCloudFolders();
      setCloudFolders(folders);
      setCloudScanned(true);
    } catch {
      setCloudScanned(true);
    } finally {
      setScanningCloud(false);
    }
  }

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
    const target = syncStatus.target as unknown as Record<string, string | number | boolean>;
    setSyncDraft(target);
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
    if (savingRef.current) {
      return;
    }
    savingRef.current = true;
    setSaving(true);
    try {
      await onSaveSettings({ ...settings, ...patch });
    } finally {
      savingRef.current = false;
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
    { id: 'general', label: t('常规', 'General') },
    { id: 'security', label: t('安全', 'Security') },
    { id: 'backup', label: t('多云备份', 'Backups') },
    { id: 'sync', label: t('远程连接', 'Remote Sync') },
    { id: 'shortcuts', label: t('快捷键', 'Shortcuts') },
    { id: 'browser', label: t('浏览器', 'Browser') },
    { id: 'cli', label: t('命令行', 'CLI') },
    { id: 'generator', label: t('密码生成', 'Generator') }
  ];

  const languageOptions: { value: LanguagePref; label: string }[] = [
    { value: 'system', label: t('跟随系统', 'System') },
    { value: 'en', label: 'English' },
    { value: 'zh', label: '简体中文' }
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
    if (backupTargets.some((item) => item.path === trimmed)) {
      return;
    }
    const next: BackupTargetConfig[] = [
      ...backupTargets,
      {
        path: trimmed,
        enabled: true,
        label: label || trimmed.split(/[/\\]/).filter(Boolean).pop() || t('备份目录', 'Backup folder'),
        max_keep: 0
      }
    ];
    void commitBackup(next, backupInterval);
  }

  const dbParentDir = dbPath.replace(/[/\\][^/\\]+$/, '').replace(/[/\\]+$/, '');

  return (
    <section className="settings-page" aria-label={t('应用设置', 'Settings')}>
      <div className="settings-container">
        <div className="settings-tabs" role="tablist" aria-label={t('设置分类', 'Settings sections')}>
          {tabs.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className={`settings-tab ${tab === item.id ? 'active' : ''}`}
              onClick={() => setTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>

        {tab === 'general' && (
          <>
            <div className="panel">
              <div className="title-with-icon">
                <SettingsIcon size={16} />
                <h2>{t('常规与窗口', 'General & Window')}</h2>
              </div>
              <div className="setting-block">
                <span className="field-label">{t('语言', 'Language')}</span>
                <div className="choice-row">
                  {languageOptions.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      disabled={saving}
                      className={`seg-btn ${pref === opt.value ? 'active choice' : ''}`}
                      onClick={() => {
                        setPref(opt.value);
                        void commit({ language: opt.value });
                      }}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="setting-list">
                <ToggleRow
                  label={t('开机自动启动', 'Launch at login')}
                  checked={settings.launch_at_login}
                  disabled={saving}
                  onChange={(v) => void commit({ launch_at_login: v })}
                />
                <ToggleRow
                  label={t('关闭窗口时最小化到菜单栏', 'Minimize to menu bar on close')}
                  checked={settings.minimize_to_tray_on_close}
                  disabled={saving}
                  onChange={(v) => void commit({ minimize_to_tray_on_close: v })}
                />
                <ToggleRow
                  label={t('启动时隐藏窗口', 'Start hidden')}
                  checked={settings.start_minimized}
                  disabled={saving}
                  onChange={(v) => void commit({ start_minimized: v })}
                />
                <ToggleRow
                  label={t('防截屏与录屏', 'Prevent screen capture')}
                  checked={settings.prevent_screen_capture}
                  disabled={saving}
                  onChange={(v) => void commit({ prevent_screen_capture: v })}
                />
                <ToggleRow
                  label={t('保存前自动备份', 'Backup before saving')}
                  checked={settings.backup_before_save}
                  disabled={saving}
                  onChange={(v) => void commit({ backup_before_save: v })}
                />
                <ToggleRow
                  label={t('自动检查更新', 'Check for updates automatically')}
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
                    <h2>{t('软件更新', 'Software Update')}</h2>
                  </div>
                  <span className={`badge ${updateInfo?.update_available ? 'warn' : 'ok'}`}>
                    {updateInfo
                      ? updateInfo.update_available
                        ? t(`可更新 v${updateInfo.latest_version}`, `Update v${updateInfo.latest_version}`)
                        : t(`v${updateInfo.current_version} 最新`, `v${updateInfo.current_version} Latest`)
                      : 'v0.2.26'}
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
                    <span>{checkingUpdate ? t('检查中…', 'Checking…') : t('检查更新', 'Check for Updates')}</span>
                  </button>
                  {updateInfo?.update_available && updateInfo.download_url && (
                    <>
                      <button
                        type="button"
                        className="btn primary compact-btn"
                        disabled={installingUpdate}
                        onClick={() => void onInstallUpdate()}
                      >
                        <span>
                          {installingUpdate
                            ? t('更新中…', 'Updating…')
                            : t('立即更新', 'Install Update')}
                        </span>
                      </button>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        disabled={installingUpdate}
                        onClick={() => void onOpenReleasePage(updateInfo.download_url!)}
                      >
                        <span>{t('浏览器下载', 'Browser Download')}</span>
                      </button>
                    </>
                  )}
                  {updateInfo?.update_available && (
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      onClick={() => void onOpenReleasePage(updateInfo.release_url)}
                    >
                      <span>{t('发布页', 'Release Notes')}</span>
                    </button>
                  )}
                </div>
                {updateProgress && updateProgress.stage !== 'cancelled' && (
                  <div className="update-progress-box" data-update-progress-stage={updateProgress.stage}>
                    <div className="update-progress-head">
                      <span
                        className={`update-progress-stage ${updateProgress.stage === 'error' ? 'error' : ''}`}
                      >
                        {resolveUpdateStageLabel(updateProgress.stage, locale)}
                      </span>
                      <div className="update-progress-right">
                        {formatUpdateProgressMeta(updateProgress) && (
                          <span className="update-progress-meta mono">
                            {formatUpdateProgressMeta(updateProgress)}
                          </span>
                        )}
                        {(updateProgress.stage === 'connecting' ||
                          updateProgress.stage === 'downloading') && (
                          <button
                            type="button"
                            className="btn danger-ghost compact-btn"
                            onClick={() => void onCancelUpdate()}
                          >
                            {t('取消', 'Cancel')}
                          </button>
                        )}
                      </div>
                    </div>
                    {updateProgress.stage !== 'error' && (
                      <div
                        className="update-progress-track"
                        role="progressbar"
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-valuenow={computeUpdateProgressPercent(updateProgress) ?? undefined}
                      >
                        <div
                          className={`update-progress-fill ${computeUpdateProgressPercent(updateProgress) === null ? 'indeterminate' : ''}`}
                          style={
                            computeUpdateProgressPercent(updateProgress) !== null
                              ? { width: `${computeUpdateProgressPercent(updateProgress)}%` }
                              : undefined
                          }
                        />
                      </div>
                    )}
                    {updateProgress.stage === 'error' && updateProgress.message && (
                      <code className="code-box mono update-progress-err">{updateProgress.message}</code>
                    )}
                  </div>
                )}
              </div>
            )}

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FolderIcon size={16} />
                  <h2>{t('当前数据库', 'Current Vault')}</h2>
                </div>
                <button type="button" className="btn ghost compact-btn" onClick={onOpenWizard}>
                  <CompassIcon size={14} />
                  <span>{t('切换或新建', 'Switch or Create')}</span>
                </button>
              </div>
              <code className="code-box mono">{dbPath || t('未打开数据库', 'No vault open')}</code>
              {keyfilePath && (
                <div className="field-group">
                  <span className="field-label">{t('密钥文件', 'Key File')}</span>
                  <code className="code-box mono">{keyfilePath}</code>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <SettingsIcon size={15} />
                  <h2>{t('本地服务连接', 'Local Daemon Connection')}</h2>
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
                  {showAdvanced ? t('收起', 'Collapse') : t('展开', 'Expand')}
                </button>
              </div>
              {showAdvanced && (
                <div className="form-grid">
                  <div className="field-group">
                    <label className="field-label" htmlFor="set-url">
                      {t('服务地址', 'Daemon URL')}
                    </label>
                    <input
                      id="set-url"
                      className="input mono"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      value={draftUrl}
                      onChange={(e) => setDraftUrl(e.target.value)}
                    />
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="set-tok">
                      {t('访问令牌', 'Access Token')}
                    </label>
                    <input
                      id="set-tok"
                      className="input mono"
                      type="password"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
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
                      {t('保存并重连', 'Save & Reconnect')}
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
              <h2>{t('锁定与剪贴板', 'Lock & Clipboard')}</h2>
            </div>

            <div className="setting-block">
              <span className="field-label">{t('无操作自动上锁', 'Auto-lock after inactivity')}</span>
              <div className="choice-row">
                {AUTO_LOCK_OPTIONS.map((opt) => (
                  <button
                    key={opt.secs}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.auto_lock_secs === opt.secs ? 'active choice' : ''}`}
                    onClick={() => void commit({ auto_lock_secs: opt.secs })}
                  >
                    {t(opt.zh, opt.en)}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-list">
              <ToggleRow
                label={t('锁屏或休眠时自动上锁', 'Lock on screen lock or sleep')}
                checked={settings.lock_on_screen_lock}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_screen_lock: v })}
              />
              <ToggleRow
                label={t('隐藏窗口时立即上锁', 'Lock when window is hidden')}
                checked={settings.lock_on_minimize}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_minimize: v })}
              />
              <ToggleRow
                label={t('锁定时清理 SSH 密钥', 'Clear SSH keys on lock')}
                checked={settings.ssh_agent_clear_on_lock}
                disabled={saving}
                onChange={(v) => void commit({ ssh_agent_clear_on_lock: v })}
              />
              <div className="setting-row">
                <div className="setting-meta">
                  <span className="setting-title">{t('生物识别快速解锁', 'Biometric Quick Unlock')}</span>
                  <span className="badge ok">
                    {t(`${quickUnlockCount} 个已就绪`, `${quickUnlockCount} ready`)}
                  </span>
                </div>
                {quickUnlockCount > 0 && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onClearQuickUnlock()}
                  >
                    {t('清除缓存', 'Clear Cache')}
                  </button>
                )}
              </div>
            </div>

            <div className="setting-block">
              <span className="field-label">{t('复制后自动清空剪贴板', 'Clear clipboard after copy')}</span>
              <div className="choice-row">
                {CLIPBOARD_OPTIONS.map((opt) => (
                  <button
                    key={opt.secs}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.clipboard_clear_secs === opt.secs ? 'active choice' : ''}`}
                    onClick={() => void commit({ clipboard_clear_secs: opt.secs })}
                  >
                    {t(opt.zh, opt.en)}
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
                  <h2>{t('多云备份', 'Cloud Backups')}</h2>
                </div>
                <div className="pill-row">
                  <span className={`badge ${backupTargets.some((item) => item.enabled) ? 'ok' : ''}`}>
                    {t(
                      `${backupTargets.filter((item) => item.enabled).length} 个启用`,
                      `${backupTargets.filter((item) => item.enabled).length} enabled`
                    )}
                  </span>
                  <button
                    type="button"
                    className="btn primary compact-btn"
                    disabled={backupBusy || !backupTargets.some((item) => item.enabled)}
                    onClick={() => {
                      setBackupBusy(true);
                      void onRunBackup()
                        .then((rep) => setBackupReport(rep))
                        .finally(() => setBackupBusy(false));
                    }}
                  >
                    <RefreshIcon size={13} />
                    <span>{backupBusy ? t('备份中…', 'Backing up…') : t('立即备份', 'Back Up Now')}</span>
                  </button>
                </div>
              </div>

              <div className="setting-block">
                <span className="field-label">{t('定时自动备份', 'Scheduled backup')}</span>
                <div className="choice-row">
                  {BACKUP_INTERVAL_OPTIONS.map((opt) => (
                    <button
                      key={opt.mins}
                      type="button"
                      disabled={backupBusy}
                      className={`seg-btn ${backupInterval === opt.mins ? 'active choice' : ''}`}
                      onClick={() => void commitBackup(backupTargets, opt.mins)}
                    >
                      {t(opt.zh, opt.en)}
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-block">
                <div className="section-head">
                  <span className="field-label">{t('网盘目录', 'Cloud Folders')}</span>
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    disabled={backupBusy || scanningCloud}
                    onClick={() => void handleScanCloudFolders()}
                  >
                    <RefreshIcon size={13} />
                    <span>
                      {scanningCloud ? t('扫描中…', 'Scanning…') : t('扫描网盘目录', 'Scan Cloud Folders')}
                    </span>
                  </button>
                </div>
                {cloudFolders.length > 0 && (
                  <div className="choice-row">
                    {cloudFolders.map((folder) => {
                      const targetPath = appendWirepassFolder(folder.path);
                      const isPrimary =
                        dbParentDir.length > 0 &&
                        targetPath.toLowerCase() === dbParentDir.toLowerCase();
                      const added = backupTargets.some((item) => item.path === targetPath);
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
                          {added ? t(`已添加 ${folder.label}`, `Added ${folder.label}`) : `+ ${folder.label}`}
                        </button>
                      );
                    })}
                  </div>
                )}
                {cloudScanned && cloudFolders.length === 0 && (
                  <span className="badge">
                    {t('未检测到本地网盘目录', 'No local cloud folders detected')}
                  </span>
                )}
              </div>

              <div className="input-row">
                <input
                  className="input mono"
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  placeholder={t('输入备份目录路径', 'Enter backup folder path')}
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
                  {t('添加', 'Add')}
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
                    {t('选择目录', 'Choose Folder')}
                  </button>
                )}
              </div>

              <div className="card-list">
                {backupTargets.length === 0 ? (
                  <div className="empty-box">{t('未添加备份目录', 'No backup folders added')}</div>
                ) : (
                  backupTargets.map((item, idx) => (
                    <div key={item.path} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{item.label || t('备份目录', 'Backup folder')}</span>
                        <span className="entry-sub mono">{item.path}</span>
                      </div>
                      <div className="pill-row">
                        <select
                          aria-label={t(`${item.label}保留份数`, `Retention count for ${item.label}`)}
                          className="input"
                          style={{ width: 'auto', padding: '4px 8px', fontSize: '12px' }}
                          value={item.max_keep}
                          disabled={backupBusy}
                          onChange={(e) => {
                            const maxKeep = Number(e.target.value) || 0;
                            const next = backupTargets.map((target, i) =>
                              i === idx ? { ...target, max_keep: maxKeep } : target
                            );
                            void commitBackup(next, backupInterval);
                          }}
                        >
                          {BACKUP_KEEP_OPTIONS.map((opt) => (
                            <option key={opt.keep} value={opt.keep}>
                              {t(opt.zh, opt.en)}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={item.enabled}
                          aria-label={t(`启用 ${item.label}`, `Enable ${item.label}`)}
                          disabled={backupBusy}
                          className={`toggle-switch ${item.enabled ? 'on' : ''}`}
                          onClick={() => {
                            const next = backupTargets.map((target, i) =>
                              i === idx ? { ...target, enabled: !target.enabled } : target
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
                          {t('移除', 'Remove')}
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
                  <h3>{t('最近备份记录', 'Recent Backup Report')}</h3>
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
                          ? t('已备份', 'Backed up')
                          : r.status === 'unchanged'
                            ? t('无变更', 'Unchanged')
                            : r.status === 'missing'
                              ? t('未挂载', 'Unavailable')
                              : t('失败', 'Failed')}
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
                  <h2>{t('远程连接', 'Remote Sync')}</h2>
                </div>
                <span className={`badge ${syncStatus?.enabled ? 'ok' : ''}`}>
                  {syncStatus?.enabled ? syncStatus.kind.toUpperCase() : t('未启用', 'Disabled')}
                </span>
              </div>

              <div className="choice-row">
                {(
                  [
                    ['none', t('关闭', 'Off')],
                    ['webdav', 'WebDAV'],
                    ['s3', 'S3'],
                    ['onedrive', 'OneDrive'],
                    ['google_drive', 'Google Drive'],
                    ['dropbox', 'Dropbox'],
                    ['sftp', 'SFTP'],
                    ['local_mirror', t('镜像目录', 'Mirror Folder')]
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
                      {t('地址', 'URL')}
                    </label>
                    <input
                      id="dav-url"
                      className="input mono"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      placeholder="https://dav.example.com/WirePass.kdbx"
                      value={String(syncDraft['url'] ?? '')}
                      onChange={(e) => setDraftField('url', e.target.value)}
                    />
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="dav-user">
                        {t('用户名', 'Username')}
                      </label>
                      <input
                        id="dav-user"
                        className="input"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={String(syncDraft['username'] ?? '')}
                        onChange={(e) => setDraftField('username', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="dav-pass">
                        {t('密码', 'Password')}
                      </label>
                      <input
                        id="dav-pass"
                        type="password"
                        className="input"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={String(syncDraft['password'] ?? '')}
                        onChange={(e) => setDraftField('password', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="dav-tok">
                      {t('Bearer 令牌', 'Bearer Token')}
                    </label>
                    <input
                      id="dav-tok"
                      type="password"
                      className="input mono"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      placeholder={t('留空则使用账号密码', 'Leave empty to use username and password')}
                      value={String(syncDraft['bearer_token'] ?? '')}
                      onChange={(e) => setDraftField('bearer_token', e.target.value)}
                    />
                  </div>
                  <div className="setting-list">
                    <ToggleRow
                      label={t('允许局域网 HTTP', 'Allow LAN HTTP')}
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={String(syncDraft['bucket'] ?? '')}
                        onChange={(e) => setDraftField('bucket', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="s3-key">
                        {t('对象路径', 'Object Key')}
                      </label>
                      <input
                        id="s3-key"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        {syncKind === 'google_drive'
                          ? t('文件名', 'File Name')
                          : t('远程路径', 'Remote Path')}
                      </label>
                      <input
                        id="cloud-path"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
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
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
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
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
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
                        {t('主机', 'Host')}
                      </label>
                      <input
                        id="sftp-host"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        placeholder="nas.local"
                        value={String(syncDraft['host'] ?? '')}
                        onChange={(e) => setDraftField('host', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-port">
                        {t('端口', 'Port')}
                      </label>
                      <input
                        id="sftp-port"
                        type="number"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={Number(syncDraft['port'] ?? 22)}
                        onChange={(e) => setDraftField('port', Number(e.target.value))}
                      />
                    </div>
                  </div>
                  <div className="two-col">
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-user">
                        {t('用户名', 'Username')}
                      </label>
                      <input
                        id="sftp-user"
                        className="input"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={String(syncDraft['username'] ?? '')}
                        onChange={(e) => setDraftField('username', e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label className="field-label" htmlFor="sftp-id">
                        {t('私钥路径', 'Identity File')}
                      </label>
                      <input
                        id="sftp-id"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        placeholder="~/.ssh/id_ed25519"
                        value={String(syncDraft['identity_file'] ?? '')}
                        onChange={(e) => setDraftField('identity_file', e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="field-group">
                    <label className="field-label" htmlFor="sftp-path">
                      {t('远程路径', 'Remote Path')}
                    </label>
                    <input
                      id="sftp-path"
                      className="input mono"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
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
                    {t('目标路径', 'Target Path')}
                  </label>
                  <input
                    id="mir-path"
                    className="input mono"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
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
                                ? t('连接正常，远端文件已存在', 'Connected, remote file exists')
                                : t('连接正常，首次同步将上传', 'Connected, first sync will upload')
                              : t('无法访问目标', 'Target unreachable')
                          )
                        )
                        .catch((err) =>
                          setSyncNote(
                            err instanceof Error ? err.message : t('连接失败', 'Connection failed')
                          )
                        )
                        .finally(() => setSyncBusy(false));
                    }}
                  >
                    {t('测试连接', 'Test Connection')}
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
                      .then(() => setSyncNote(t('已保存同步配置', 'Sync configuration saved')))
                      .catch((err) =>
                        setSyncNote(
                          err instanceof Error ? err.message : t('保存失败', 'Save failed')
                        )
                      )
                      .finally(() => setSyncBusy(false));
                  }}
                >
                  {t('保存配置', 'Save Config')}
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
                          t(
                            `${r.action} · 新增 ${r.entries_added} 更新 ${r.entries_updated} 删除 ${r.entries_deleted}`,
                            `${r.action} · +${r.entries_added} ~${r.entries_updated} -${r.entries_deleted}`
                          )
                        )
                      )
                      .catch((err) =>
                        setSyncNote(
                          err instanceof Error ? err.message : t('同步失败', 'Sync failed')
                        )
                      )
                      .finally(() => setSyncBusy(false));
                  }}
                >
                  <RefreshIcon size={13} />
                  <span>{t('立即同步', 'Sync Now')}</span>
                </button>
              </div>
              {syncNote && <span className="entry-sub mono">{syncNote}</span>}
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FolderIcon size={16} />
                  <h2>{t('网盘与共享目录', 'Cloud & Shared Folders')}</h2>
                </div>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  disabled={scanningCloud}
                  onClick={() => void handleScanCloudFolders()}
                >
                  <RefreshIcon size={13} />
                  <span>
                    {scanningCloud ? t('扫描中…', 'Scanning…') : t('扫描网盘目录', 'Scan Cloud Folders')}
                  </span>
                </button>
              </div>
              {cloudFolders.length > 0 ? (
                <div className="chip-row">
                  {cloudFolders.map((f) => (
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
                  ))}
                </div>
              ) : cloudScanned ? (
                <div className="chip-row">
                  <span className="badge">
                    {t('未检测到本地网盘目录', 'No local cloud folders detected')}
                  </span>
                </div>
              ) : null}
              {isTauri && (
                <div className="input-row">
                  <input
                    className="input mono"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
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
                        .then(() =>
                          setSyncNote(
                            t('已请求系统挂载共享目录', 'Requested system to mount share')
                          )
                        )
                        .catch((err) =>
                          setSyncNote(
                            typeof err === 'string' ? err : t('挂载失败', 'Mount failed')
                          )
                        );
                    }}
                  >
                    {t('挂载', 'Mount')}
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
                <h2>{t('快捷键', 'Shortcuts')}</h2>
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
                {t('恢复默认', 'Reset Defaults')}
              </button>
            </div>

            {shortcutConflict && (
              <div className="alert" role="alert">
                {shortcutConflict}
              </div>
            )}

            <div className="setting-list">
              <ShortcutRecorderRow
                label={t('全局呼出', 'Global Summon')}
                tag={isTauri ? t('全局', 'Global') : t('桌面端', 'Desktop')}
                value={settings.global_summon_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ global_summon_shortcut: v })}
              />
              <ShortcutRecorderRow
                label={t('快速搜索', 'Quick Search')}
                tag={t('应用内', 'In-App')}
                value={settings.quick_pick_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ quick_pick_shortcut: v })}
              />
              <ShortcutRecorderRow
                label={t('新建条目', 'New Entry')}
                tag={t('应用内', 'In-App')}
                value={settings.new_entry_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ new_entry_shortcut: v })}
              />
              <ShortcutRecorderRow
                label={t('立即锁定', 'Lock Now')}
                tag={t('应用内', 'In-App')}
                value={settings.lock_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ lock_shortcut: v })}
              />
            </div>

            <div className="section-head" style={{ marginTop: '14px' }}>
              <h3>{t('选中条目快捷键', 'Selected Entry Shortcuts')}</h3>
            </div>
            <div className="setting-list">
              {(
                [
                  [t('复制密码', 'Copy Password'), formatShortcutDisplay('CommandOrControl+C')],
                  [t('复制账号', 'Copy Username'), formatShortcutDisplay('CommandOrControl+B')],
                  [t('复制验证码', 'Copy TOTP'), formatShortcutDisplay('CommandOrControl+T')],
                  [t('复制网址', 'Copy URL'), formatShortcutDisplay('CommandOrControl+U')],
                  [t('打开网址', 'Open URL'), formatShortcutDisplay('CommandOrControl+Shift+U')],
                  [t('编辑条目', 'Edit Entry'), formatShortcutDisplay('CommandOrControl+E')],
                  [t('克隆条目', 'Clone Entry'), formatShortcutDisplay('CommandOrControl+D')],
                  [
                    t('移入回收站', 'Move to Trash'),
                    isMacPlatform() ? '⌘ ⌫' : 'Delete'
                  ],
                  [t('聚焦搜索', 'Focus Search'), formatShortcutDisplay('CommandOrControl+F')],
                  [t('切换条目', 'Navigate Entries'), '↑ / ↓']
                ] as const
              ).map(([label, keys]) => (
                <div key={label} className="setting-row">
                  <span className="setting-label">{label}</span>
                  <span className="kbd-chip mono">{keys}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'browser' && (
          <div className="panel">
            <div className="title-with-icon">
              <GlobeIcon size={16} />
              <h2>{t('浏览器集成', 'Browser Integration')}</h2>
            </div>

            <div className="setting-list">
              {browsers.map((b) => (
                <div key={b.id} className="setting-row">
                  <div className="browser-meta">
                    <div className="setting-meta">
                      <span className="setting-title">{b.name}</span>
                      <span className={`badge ${b.enabled ? 'ok' : ''}`}>
                        {b.enabled ? t('已启用', 'Enabled') : t('未启用', 'Disabled')}
                      </span>
                    </div>
                    <span className="entry-sub mono">{b.manifest_path}</span>
                  </div>
                  <div className="pill-row">
                    {isTauri && (
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        disabled={installingExtFor !== null}
                        onClick={() => {
                          setInstallingExtFor(b.id);
                          void onInstallBrowserExtension(b.id, customExtId.trim() || undefined)
                            .then((res) => {
                              if (res) {
                                setExtInstallResult(res);
                              }
                            })
                            .finally(() => setInstallingExtFor(null));
                        }}
                      >
                        {installingExtFor === b.id
                          ? t('准备中…', 'Preparing…')
                          : t('安装扩展', 'Install Extension')}
                      </button>
                    )}
                    <button
                      type="button"
                      role="switch"
                      aria-checked={b.enabled}
                      aria-label={t(`启用 ${b.name} 集成`, `Enable ${b.name} integration`)}
                      className={`toggle-switch ${b.enabled ? 'on' : ''}`}
                      onClick={() =>
                        void onToggleBrowser(b.id, !b.enabled, customExtId.trim() || undefined)
                      }
                    >
                      <span className="toggle-knob" />
                    </button>
                  </div>
                </div>
              ))}
            </div>

            {extInstallResult && (
              <div
                className="modal-backdrop"
                role="dialog"
                aria-modal="true"
                aria-label={t('安装浏览器扩展', 'Install Browser Extension')}
                onClick={(e) => {
                  if (e.target === e.currentTarget) {
                    setExtInstallResult(null);
                  }
                }}
              >
                <div className="modal-card quick-pick">
                  <div className="section-head">
                    <div className="title-with-icon">
                      <GlobeIcon size={16} />
                      <h3>
                        {t(
                          `安装 ${extInstallResult.browser_name} 扩展`,
                          `Install ${extInstallResult.browser_name} Extension`
                        )}
                      </h3>
                    </div>
                    <span className="badge ok">
                      {t('桥接已启用', 'Bridge Active')}
                    </span>
                  </div>

                  {extInstallResult.mode === 'store' ? (
                    <div className="panel-inset">
                      <span className="setting-title">
                        {t('已在浏览器中触发安装', 'Install opened in browser')}
                      </span>
                      <span className="entry-sub">
                        {t(
                          '请在浏览器弹出的页面中确认「添加扩展」，无需任何手动配置。',
                          'Confirm adding the extension in your browser window. No manual setup is required.'
                        )}
                      </span>
                    </div>
                  ) : (
                    <>
                      <span className="entry-sub">
                        {t(
                          '商店审核上架前，使用客户端内置扩展包本地加载，固定扩展 ID 已自动注册。',
                          'Using the bundled local extension while store submission is pending. The fixed extension ID is pre-registered.'
                        )}
                      </span>

                      <div className="panel-inset">
                        <span className="setting-title">
                          {extInstallResult.browser === 'firefox'
                            ? t('1. 打开 Firefox 调试页', '1. Open Firefox Debugging Page')
                            : t('1. 打开浏览器扩展页并开启开发者模式', '1. Open Extensions Page & Enable Developer Mode')}
                        </span>
                        <div className="cmd-bar compact">
                          <code className="mono">{extInstallResult.extensions_page_url}</code>
                          <div className="pill-row">
                            <button
                              type="button"
                              className="btn primary compact-btn"
                              onClick={() => void onOpenBrowserExtensionsPage(extInstallResult.browser)}
                            >
                              {t('打开扩展页', 'Open Page')}
                            </button>
                            <button
                              type="button"
                              className="btn ghost compact-btn"
                              onClick={() =>
                                void onCopyText(
                                  extInstallResult.extensions_page_url,
                                  t('扩展页地址', 'Extensions page URL')
                                )
                              }
                            >
                              {t('复制', 'Copy')}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="panel-inset">
                        <span className="setting-title">
                          {extInstallResult.browser === 'firefox'
                            ? t(
                                '2. 点「临时载入附加组件」并选择目录中的 manifest.json',
                                '2. Click Load Temporary Add-on & Pick manifest.json'
                              )
                            : t(
                                '2. 将选中的扩展文件夹直接拖进扩展页，或点「加载已解压的扩展程序」',
                                '2. Drag the highlighted folder into the extensions page, or click Load unpacked'
                              )}
                        </span>
                        <div className="cmd-bar compact">
                          <code className="mono">{extInstallResult.extension_dir}</code>
                          <div className="pill-row">
                            <button
                              type="button"
                              className="btn primary compact-btn"
                              onClick={() =>
                                void onOpenFolder(
                                  extInstallResult.browser === 'firefox'
                                    ? `${extInstallResult.extension_dir}/manifest.json`
                                    : extInstallResult.extension_dir
                                )
                              }
                            >
                              {extInstallResult.browser === 'firefox'
                                ? t('定位 manifest.json', 'Reveal manifest.json')
                                : t('定位扩展文件夹', 'Reveal Folder')}
                            </button>
                            <button
                              type="button"
                              className="btn ghost compact-btn"
                              onClick={() =>
                                void onCopyText(
                                  extInstallResult.extension_dir,
                                  t('扩展目录路径', 'Extension folder path')
                                )
                              }
                            >
                              {t('复制', 'Copy')}
                            </button>
                          </div>
                        </div>
                      </div>
                    </>
                  )}

                  <div className="section-head">
                    <span className="entry-sub mono">ID: {extInstallResult.extension_id}</span>
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      onClick={() => setExtInstallResult(null)}
                    >
                      {t('完成', 'Done')}
                    </button>
                  </div>
                </div>
              </div>
            )}

            <div className="field-group">
              <label className="field-label" htmlFor="ext-id">
                {t('自定义扩展 ID', 'Custom Extension ID')}
              </label>
              <input
                id="ext-id"
                className="input mono"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                placeholder={t('留空使用默认扩展 ID', 'Leave empty to use default extension ID')}
                value={customExtId}
                onChange={(e) => setCustomExtId(e.target.value)}
              />
            </div>

            <div className="setting-block">
              <div className="section-head">
                <span className="field-label">
                  {t('异常请求熔断阈值', 'Anomaly circuit-breaker threshold')}
                </span>
                {circuitTripped && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onResetCircuit()}
                  >
                    {t('解除熔断', 'Reset Breaker')}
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
                    {t(opt.zh, opt.en)}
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
                  <h2>{t('wirepass 命令行', 'wirepass CLI')}</h2>
                </div>
                <span className={`badge ${cliStatus?.cli_installed ? 'ok' : ''}`}>
                  {cliStatus?.cli_installed ? t('已安装', 'Installed') : t('未安装', 'Not Installed')}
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
                    {cliStatus?.cli_installed
                      ? t('重新安装', 'Reinstall')
                      : t('安装到 PATH', 'Install to PATH')}
                  </button>
                  {cliStatus?.cli_installed && (
                    <button
                      type="button"
                      className="btn danger-ghost compact-btn"
                      onClick={() => void onUninstallCli()}
                    >
                      {t('卸载', 'Uninstall')}
                    </button>
                  )}
                </div>
              </div>

              <pre className="code-box mono">{`wirepass status
wirepass unlock
wirepass list --ai-only
wirepass run --env API_KEY="${t('wp://AI 凭证/OpenAI', 'wp://AI Credentials/OpenAI')}" -- curl https://api.openai.com/v1/models`}</pre>
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <ShieldIcon size={16} />
                  <h2>{t('AI 技能', 'AI Skill')}</h2>
                </div>
                <span className={`badge ${cliStatus?.skill_installed ? 'ok' : ''}`}>
                  {cliStatus?.skill_installed ? t('已安装', 'Installed') : t('未安装', 'Not Installed')}
                </span>
              </div>

              <div className="pill-row">
                <button
                  type="button"
                  className="btn primary compact-btn"
                  onClick={() => void onInstallSkill()}
                >
                  <CheckIcon size={13} />
                  <span>{t('安装到 Agent 目录', 'Install to Agent Folder')}</span>
                </button>
                {cliStatus?.skill_content && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() =>
                      void onCopyText(
                        cliStatus.skill_content,
                        t('已复制 SKILL.md 全文', 'Copied SKILL.md')
                      )
                    }
                  >
                    <CopyIcon size={13} />
                    <span>{t('复制 SKILL.md', 'Copy SKILL.md')}</span>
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
                <h2>{t('SSH 密钥代理', 'SSH Key Agent')}</h2>
              </div>
              <div className="setting-list">
                <ToggleRow
                  label={t('自动同步到系统 SSH Agent', 'Sync to system SSH Agent')}
                  badge={
                    sshLoadedKeys > 0
                      ? t(`${sshLoadedKeys} 个已加载`, `${sshLoadedKeys} loaded`)
                      : undefined
                  }
                  checked={settings.ssh_agent_sync_system}
                  disabled={saving}
                  onChange={(v) => void commit({ ssh_agent_sync_system: v })}
                />
                <ToggleRow
                  label={t('锁定时清理 SSH 密钥', 'Clear SSH keys on lock')}
                  checked={settings.ssh_agent_clear_on_lock}
                  disabled={saving}
                  onChange={(v) => void commit({ ssh_agent_clear_on_lock: v })}
                />
                {sshLoadedKeys > 0 && (
                  <div className="setting-row">
                    <div className="setting-meta">
                      <span className="setting-title">
                        {t('已加载到系统代理', 'Loaded in system agent')}
                      </span>
                      <span className="badge ok">
                        {t(`${sshLoadedKeys} 个密钥`, `${sshLoadedKeys} keys`)}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn danger-ghost compact-btn"
                      onClick={() => void onClearSshKeys()}
                    >
                      {t('立即清理', 'Clear Now')}
                    </button>
                  </div>
                )}
                <ToggleRow
                  label={t('启用独立代理', 'Enable standalone agent')}
                  badge={t('重启生效', 'Restart required')}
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
                        t('已复制 SSH_AUTH_SOCK 命令', 'Copied SSH_AUTH_SOCK command')
                      )
                    }
                  >
                    <CopyIcon size={13} />
                    <span>{t('复制', 'Copy')}</span>
                  </button>
                </div>
              )}
            </div>
          </>
        )}

        {tab === 'generator' && (
          <div className="panel">
            <div className="section-head">
              <div className="title-with-icon">
                <LockIcon size={16} />
                <h2>{t('密码生成', 'Password Generator')}</h2>
              </div>
              <button
                type="button"
                className="btn primary compact-btn"
                onClick={onOpenPasswordGenerator}
              >
                <WandIcon size={13} />
                <span>{t('打开高级生成器', 'Open Generator')}</span>
              </button>
            </div>

            <div className="setting-block">
              <span className="field-label">{t('随机密码长度', 'Password length')}</span>
              <div className="choice-row">
                {PASS_LENGTH_OPTIONS.map((len) => (
                  <button
                    key={len}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.gen_password_length === len ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_password_length: len })}
                  >
                    {t(`${len} 位`, `${len} chars`)}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-list">
              <ToggleRow
                label={t('包含特殊符号', 'Include symbols')}
                checked={settings.gen_include_symbols}
                disabled={saving}
                onChange={(v) => void commit({ gen_include_symbols: v })}
              />
            </div>

            <div className="setting-block">
              <span className="field-label">{t('词组词数', 'Passphrase words')}</span>
              <div className="choice-row">
                {WORD_COUNT_OPTIONS.map((w) => (
                  <button
                    key={w}
                    type="button"
                    disabled={saving}
                    className={`seg-btn ${settings.gen_passphrase_words === w ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_passphrase_words: w })}
                  >
                    {t(`${w} 词`, `${w} words`)}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-block">
              <span className="field-label">{t('词组分隔符', 'Word separator')}</span>
              <div className="choice-row">
                {SEP_OPTIONS.map((sep) => (
                  <button
                    key={sep.value}
                    type="button"
                    disabled={saving}
                    className={`seg-btn mono ${settings.gen_passphrase_separator === sep.value ? 'active choice' : ''}`}
                    onClick={() => void commit({ gen_passphrase_separator: sep.value })}
                  >
                    {t(sep.zh, sep.en)}
                  </button>
                ))}
              </div>
            </div>

            <div className="cmd-bar">
              <code className="mono">
                {previewVal || t('点击右侧按当前规则试生成', 'Click to preview with current rules')}
              </code>
              <div className="pill-row">
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void handlePreview('password')}
                >
                  <RefreshIcon size={13} />
                  <span>{t('试看密码', 'Preview Password')}</span>
                </button>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void handlePreview('passphrase')}
                >
                  <span>{t('试看词组', 'Preview Passphrase')}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
