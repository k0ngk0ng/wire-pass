import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AgentLease,
  AiEntryPolicy,
  ApprovalHistoryItem,
  AttachmentDataDto,
  AuditEvent,
  BackupStatusDto,
  BackupTargetConfig,
  BioKeyDeviceInfo,
  BioKeyHidEndpoint,
  BioKeyHidLiveStatus,
  BioKeyMode,
  BrowserExtensionInstallResult,
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  DaemonClient,
  DaemonStatus,
  DetectedBiometricDevice,
  EntryDetailDto,
  EntryMutationInput,
  EntrySshPolicy,
  EntrySummaryDto,
  GroupNodeDto,
  HistoryItemDto,
  LanApproverStatus,
  LoadedSshEntryDto,
  PendingApproval,
  QuickUnlockSlotInfo,
  SyncStatusDto,
  SyncTarget,
  UpdateCheckResult
} from './api';
import { AuthorizationCenter } from './AuthorizationCenter';
import {
  ArrowLeftIcon,
  BotIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CompassIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  FolderIcon,
  HistoryIcon,
  KeyIcon,
  LayersIcon,
  ListIcon,
  LockIcon,
  PaperclipIcon,
  PlusIcon,
  RefreshIcon,
  RotateCcwIcon,
  SearchIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  UploadIcon,
  WandIcon,
  XIcon
} from './icons';
import { I18nProvider, useI18n } from './i18n';
import { type AppLocale, type LanguagePref, normalizeLanguagePref } from './locale';
import {
  DEFAULT_SETTINGS,
  DesktopSettings,
  SettingsPage,
  formatShortcutDisplay,
  isMacPlatform,
  matchesShortcut
} from './settings';
import {
  computeAdjacentEntryUuid,
  EntryShortcutAction,
  hasActiveTextSelection,
  isCloseWindowShortcut,
  isEditableTargetElement,
  resolveEntryShortcut,
  shouldInterceptCopyEvent
} from './entryShortcuts';
import {
  clampContextMenuPosition,
  computeNextExpandedGroupsOnSidebarClick,
  getEntryUrls,
  isFilePermissionError,
  normalizeEntryUrls,
  searchMatchedFolders,
  shouldFocusUnlockPassword
} from './searchHelpers';
import { PasswordGeneratorModal, PasswordGeneratorView } from './PasswordGeneratorModal';
import { UpdateDownloadProgress } from './updateHelpers';
import { SetupWizard } from './wizard';

type NavView =
  | 'all'
  | 'ai'
  | 'trash'
  | 'generator'
  | 'approvals'
  | 'biometrics'
  | 'audit'
  | 'settings'
  | `group:${string}`;

interface TauriInvokeWindow {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
}

interface BootstrapResponse {
  mode: 'ready' | 'needs_setup';
  daemon_url: string;
  token: string;
  db_path: string;
  keyfile_path: string | null;
  default_db_path: string;
  suggested_kdbx_files: string[];
  ssh_agent_socket: string;
  shortcut_conflict?: string | null;
  permission_error?: string | null;
  system_locale?: string | null;
  settings: DesktopSettings;
}

interface FlatGroup {
  uuid: string;
  name: string;
  depth: number;
  entryCount: number;
  isRecycleBin: boolean;
}

interface EntryFormState {
  title: string;
  groupUuid: string;
  username: string;
  password: string;
  urls: string[];
  totpSecret: string;
  tagsText: string;
  notes: string;
  allowRun: boolean;
  allowProxy: boolean;
  allowedHostsText: string;
  injectHeader: string;
  requireBiometric: boolean;
  sshPrivateKey: string;
}

const DEFAULT_AI_POLICY: AiEntryPolicy = {
  allow_run: false,
  allow_proxy: false,
  allowed_hosts: [],
  inject_header: null,
  require_biometric: false
};

const EMPTY_FORM: EntryFormState = {
  title: '',
  groupUuid: '',
  username: '',
  password: '',
  urls: [''],
  totpSecret: '',
  tagsText: '',
  notes: '',
  allowRun: false,
  allowProxy: false,
  allowedHostsText: '',
  injectHeader: '',
  requireBiometric: false,
  sshPrivateKey: ''
};

interface PickedAttachmentFile {
  name: string;
  size_bytes: number;
  data_b64: string;
}

const MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024;

const ACTION_LABELS: Record<string, [string, string]> = {
  unlock: ['主密码解锁', 'Master Password Unlock'],
  unlock_quick: ['生物识别快速解锁', 'Biometric Quick Unlock'],
  lock: ['锁定数据库', 'Lock Vault'],
  group_create: ['新建分组', 'Create Group'],
  entry_create: ['新建条目', 'Create Entry'],
  entry_clone: ['克隆条目', 'Clone Entry'],
  entry_update: ['编辑条目', 'Update Entry'],
  entry_read: ['查看条目', 'Read Entry'],
  entry_delete: ['删除条目', 'Delete Entry'],
  attachment_read: ['查看附件', 'Read Attachment'],
  attachment_add: ['导入附件', 'Import Attachment'],
  attachment_delete: ['删除附件', 'Delete Attachment'],
  history_attachment_read: ['查看历史附件', 'Read History Attachment'],
  history_restore: ['恢复历史版本', 'Restore History Version'],
  history_delete: ['删除历史版本', 'Delete History Snapshot'],
  database_merge: ['合并同步', 'Merge & Sync'],
  browser_fill: ['浏览器填充', 'Browser Autofill'],
  browser_totp: ['浏览器验证码', 'Browser TOTP'],
  cli_run: ['CLI 命令注入', 'CLI Command Injection'],
  cli_proxy: ['CLI 代理请求', 'CLI Proxy Request'],
  cli_totp: ['CLI 验证码', 'CLI TOTP'],
  lease_revoke: ['吊销 AI 租约', 'Revoke AI Lease'],
  quick_enroll: ['启用快速解锁', 'Enable Quick Unlock'],
  quick_clear: ['清除快速解锁', 'Clear Quick Unlock'],
  biokey_bind: ['绑定 BioKey 指纹', 'Bind BioKey Fingerprint'],
  biokey_hid_bind: ['绑定 BioKey HID 指纹', 'Bind BioKey HID Fingerprint'],
  biokey_hid_unlock: ['BioKey HID 指纹解锁', 'BioKey HID Unlock'],
  config_update: ['更新安全设置', 'Update Security Settings'],
  ssh_agent_load: ['加载 SSH 密钥', 'Load SSH Keys'],
  ssh_agent_clear: ['清理 SSH 密钥', 'Clear SSH Keys'],
  ssh_policy_update: ['更新 SSH 策略', 'Update SSH Policy'],
  ssh_entry_load: ['加载条目 SSH 密钥', 'Load Entry SSH Key'],
  ssh_entry_unload: ['卸载条目 SSH 密钥', 'Unload Entry SSH Key'],
  ssh_sign: ['SSH 代理签名', 'SSH Agent Sign'],
  multi_backup_config: ['更新多云备份', 'Update Multi-Cloud Backup'],
  multi_backup_run: ['执行多云备份', 'Run Multi-Cloud Backup']
};

const OUTCOME_LABELS: Record<string, [string, string]> = {
  allow: ['允许', 'Allowed'],
  ok: ['成功', 'OK'],
  deny: ['拒绝', 'Denied'],
  denied: ['拒绝', 'Denied'],
  error: ['错误', 'Error'],
  fail: ['失败', 'Failed'],
  failed: ['失败', 'Failed']
};

function getActionLabel(action: string, t: (zh: string, en: string) => string): string {
  const pair = ACTION_LABELS[action];
  return pair ? t(pair[0], pair[1]) : action;
}

function getOutcomeLabel(outcome: string, t: (zh: string, en: string) => string): string {
  const pair = OUTCOME_LABELS[outcome];
  return pair ? t(pair[0], pair[1]) : outcome;
}

function formatDateTime(raw: string, locale: AppLocale): string {
  if (!raw) {
    return '—';
  }
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) {
    return raw;
  }
  return new Intl.DateTimeFormat(locale === 'zh' ? 'zh-CN' : 'en-US', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  }).format(date);
}

const DEFAULT_BROWSERS: BrowserIntegrationStatus[] = [
  { id: 'chrome', name: 'Google Chrome', enabled: false, manifest_path: '' },
  { id: 'edge', name: 'Microsoft Edge', enabled: false, manifest_path: '' },
  { id: 'firefox', name: 'Mozilla Firefox', enabled: false, manifest_path: '' },
  { id: 'brave', name: 'Brave', enabled: false, manifest_path: '' }
];

function readInitialParams(): { url: string; token: string; forceWizard: boolean } {
  const params = new URLSearchParams(window.location.search);
  return {
    url: params.get('daemon') ?? 'http://127.0.0.1:47891',
    token: params.get('token') ?? '',
    forceWizard: params.get('wizard') === '1'
  };
}

function basenameOf(pathStr: string): string {
  const parts = pathStr.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] ?? pathStr;
}

function formatTotpCode(code: string): string {
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  return code;
}

function maskPassword(password: string): string {
  const len = Array.from(password).length;
  return len > 0 ? '•'.repeat(len) : '';
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = window.atob(b64.trim());
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return window.btoa(binary);
}

function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function formatGroupPath(raw: string): string {
  const parts = raw.split('/').filter(Boolean);
  if (parts.length > 1) {
    return parts.slice(1).join(' / ');
  }
  return raw;
}

function flattenGroups(node: GroupNodeDto | null): FlatGroup[] {
  if (!node) {
    return [];
  }
  const out: FlatGroup[] = [];
  const walk = (g: GroupNodeDto, depth: number) => {
    if (!g.is_recycle_bin) {
      out.push({
        uuid: g.uuid,
        name: g.name,
        depth,
        entryCount: g.entry_count,
        isRecycleBin: g.is_recycle_bin
      });
    }
    for (const child of g.children) {
      walk(child, depth + 1);
    }
  };
  for (const child of node.children) {
    walk(child, 0);
  }
  return out;
}

function findGroupByUuid(node: GroupNodeDto | null, targetUuid: string): GroupNodeDto | null {
  if (!node) {
    return null;
  }
  if (node.uuid === targetUuid) {
    return node;
  }
  for (const child of node.children) {
    const found = findGroupByUuid(child, targetUuid);
    if (found) {
      return found;
    }
  }
  return null;
}

function findGroupAncestors(node: GroupNodeDto | null, targetUuid: string): string[] {
  if (!node) {
    return [];
  }
  if (node.uuid === targetUuid) {
    return [node.uuid];
  }
  for (const child of node.children) {
    const path = findGroupAncestors(child, targetUuid);
    if (path.length > 0) {
      return [node.uuid, ...path];
    }
  }
  return [];
}

function formFromDetail(d: EntryDetailDto): EntryFormState {
  const existingUrls = getEntryUrls(d);
  return {
    title: d.title,
    groupUuid: d.group_uuid,
    username: d.username,
    password: d.password,
    urls: existingUrls.length > 0 ? existingUrls : [''],
    totpSecret: d.totp_secret ?? '',
    tagsText: d.tags.join(', '),
    notes: d.notes,
    allowRun: d.ai_policy.allow_run,
    allowProxy: d.ai_policy.allow_proxy,
    allowedHostsText: d.ai_policy.allowed_hosts.join(', '),
    injectHeader: d.ai_policy.inject_header ?? '',
    requireBiometric: d.ai_policy.require_biometric,
    sshPrivateKey: ''
  };
}

export function App() {
  const [langPref, setLangPref] = useState<LanguagePref>('system');
  const [systemLocale, setSystemLocale] = useState<string | undefined>(undefined);
  const handleSyncLocale = useCallback((pref: string | undefined | null, sys?: string) => {
    setLangPref(normalizeLanguagePref(pref));
    if (sys !== undefined) {
      setSystemLocale(sys || undefined);
    }
  }, []);
  return (
    <I18nProvider initialPref={langPref} systemLocale={systemLocale}>
      <AppContent onSyncLocale={handleSyncLocale} />
    </I18nProvider>
  );
}

function AppContent({
  onSyncLocale
}: {
  onSyncLocale: (pref: string | undefined | null, sys?: string) => void;
}) {
  const { t, locale, setPref } = useI18n();
  const tRef = useRef(t);
  tRef.current = t;
  const initial = useMemo(() => readInitialParams(), []);
  const tauriInvoke = useMemo(
    () => (window as unknown as TauriInvokeWindow).__TAURI_INTERNALS__?.invoke,
    []
  );
  const isTauri = Boolean(tauriInvoke);

  const [booting, setBooting] = useState(isTauri);
  const [showWizard, setShowWizard] = useState(initial.forceWizard);
  const [canDismissWizard, setCanDismissWizard] = useState(!initial.forceWizard);
  const [suggestedKdbxFiles, setSuggestedKdbxFiles] = useState<string[]>([]);
  const [defaultDbPath, setDefaultDbPath] = useState('');
  const [dbPath, setDbPath] = useState('');
  const [keyfilePath, setKeyfilePath] = useState<string | null>(null);
  const [sshAgentSocket, setSshAgentSocket] = useState('');
  const [shortcutConflict, setShortcutConflict] = useState<string | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateDownloadProgress | null>(null);

  const [daemonUrl, setDaemonUrl] = useState(initial.url);
  const [token, setToken] = useState(initial.token);
  const [settings, setSettings] = useState<DesktopSettings>(DEFAULT_SETTINGS);
  const [browsers, setBrowsers] = useState<BrowserIntegrationStatus[]>(DEFAULT_BROWSERS);
  const [cliStatus, setCliStatus] = useState<CliAndSkillStatus | null>(null);
  const [syncStatus, setSyncStatus] = useState<SyncStatusDto | null>(null);
  const [backupStatus, setBackupStatus] = useState<BackupStatusDto | null>(null);

  const client = useMemo(() => new DaemonClient(daemonUrl, token), [daemonUrl, token]);

  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [groupRoot, setGroupRoot] = useState<GroupNodeDto | null>(null);
  const [entries, setEntries] = useState<EntrySummaryDto[]>([]);
  const [selectedUuid, setSelectedUuid] = useState<string | null>(null);
  const [detail, setDetail] = useState<EntryDetailDto | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [liveTotp, setLiveTotp] = useState<{ code: string; remaining: number } | null>(null);

  const attachmentInputRef = useRef<HTMLInputElement | null>(null);
  const [attachmentBusy, setAttachmentBusy] = useState(false);
  const [attachmentDragOver, setAttachmentDragOver] = useState(false);
  const [attachmentPreview, setAttachmentPreview] = useState<AttachmentDataDto | null>(null);
  const [attachmentPreviewUrl, setAttachmentPreviewUrl] = useState<string | null>(null);
  const [attachmentPreviewText, setAttachmentPreviewText] = useState<string | null>(null);

  const [selectedHistory, setSelectedHistory] = useState<HistoryItemDto | null>(null);
  const [showHistoryPassword, setShowHistoryPassword] = useState(false);
  const [showHistoryTotp, setShowHistoryTotp] = useState(false);
  const [historyBusy, setHistoryBusy] = useState(false);

  const [sshBusy, setSshBusy] = useState(false);
  const [loadedSshOpen, setLoadedSshOpen] = useState(false);
  const [loadedSshLoading, setLoadedSshLoading] = useState(false);
  const [loadedSshEntries, setLoadedSshEntries] = useState<LoadedSshEntryDto[]>([]);

  const [nav, setNav] = useState<NavView>('all');
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const wasUnlockedRef = useRef(false);
  const [query, setQuery] = useState('');
  const [searchResults, setSearchResults] = useState<EntrySummaryDto[] | null>(null);
  const [quickPickOpen, setQuickPickOpen] = useState(false);
  const [quickPickQuery, setQuickPickQuery] = useState('');
  const [quickPickSearch, setQuickPickSearch] = useState<EntrySummaryDto[] | null>(null);

  const [editorMode, setEditorMode] = useState<'view' | 'create' | 'edit'>('view');
  const [entryModalOpen, setEntryModalOpen] = useState(false);
  const [form, setForm] = useState<EntryFormState>(EMPTY_FORM);
  const [showFormPassword, setShowFormPassword] = useState(false);
  const [savingEntry, setSavingEntry] = useState(false);
  const savingEntryRef = useRef(false);
  const [entryMenu, setEntryMenu] = useState<{
    item: EntrySummaryDto;
    left: number;
    top: number;
  } | null>(null);
  const entryMenuRef = useRef<HTMLDivElement | null>(null);
  const [pwGenState, setPwGenState] = useState<{
    open: boolean;
    initialMode?: 'password' | 'passphrase';
    onApply?: (pw: string) => void;
  }>({ open: false });

  const openPasswordGenerator = useCallback(
    (opts?: { mode?: 'password' | 'passphrase'; onApply?: (pw: string) => void }) => {
      setEntryMenu(null);
      setPwGenState({
        open: true,
        initialMode: opts?.mode,
        onApply: opts?.onApply
      });
    },
    []
  );

  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [lockMenuOpen, setLockMenuOpen] = useState(false);
  const lockMenuRef = useRef<HTMLDivElement | null>(null);

  const [masterPass, setMasterPass] = useState('');
  const [showMasterPass, setShowMasterPass] = useState(false);
  const [unlockKeyfile, setUnlockKeyfile] = useState('');
  const [unlockReadOnly, setUnlockReadOnly] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [unlockingSlotId, setUnlockingSlotId] = useState<string | null>(null);
  const [windowActive, setWindowActive] = useState(
    () => typeof document !== 'undefined' && !document.hidden && document.hasFocus()
  );
  const [bioKeyWakeSeq, setBioKeyWakeSeq] = useState(0);
  const bioKeyAbortRef = useRef<AbortController | null>(null);
  const autoBioKeyWakeHandledRef = useRef<number>(-1);
  const wasLockedRef = useRef<boolean>(true);

  const [bioDevices, setBioDevices] = useState<DetectedBiometricDevice[]>([]);
  const [bioKeyPort, setBioKeyPort] = useState('');
  const [bioKeyBaud, setBioKeyBaud] = useState(57600);
  const [bioKeyMode, setBioKeyMode] = useState<BioKeyMode>(() => {
    const saved = window.localStorage.getItem('wirepass.biokey.mode');
    return saved === 'hid' || saved === 'cdc' || saved === 'auto' ? saved : 'auto';
  });
  const [bioKeyHidLive, setBioKeyHidLive] = useState<BioKeyHidLiveStatus | null>(null);
  const [bioKeyHidEndpoints, setBioKeyHidEndpoints] = useState<BioKeyHidEndpoint[]>([]);
  const [bioKeySlotInput, setBioKeySlotInput] = useState('');
  const [bioKeyBusy, setBioKeyBusy] = useState(false);
  const [bioKeyInfo, setBioKeyInfo] = useState<BioKeyDeviceInfo | null>(null);
  const [bioKeyMsg, setBioKeyMsg] = useState<string | null>(null);
  const bioKeyAutoProbedRef = useRef<string | null>(null);
  const bioKeyBaudRef = useRef(bioKeyBaud);
  bioKeyBaudRef.current = bioKeyBaud;
  const detectedBioKeyPort = useMemo(
    () => bioDevices.find((d) => d.driver === 'biokey_cdc' && d.path.trim())?.path ?? '',
    [bioDevices]
  );
  const detectedBioKeyHid = useMemo(
    () => bioDevices.find((d) => d.driver === 'biokey_hid') ?? null,
    [bioDevices]
  );

  useEffect(() => {
    window.localStorage.setItem('wirepass.biokey.mode', bioKeyMode);
  }, [bioKeyMode]);
  const [leases, setLeases] = useState<AgentLease[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApproval[]>([]);
  const [approvalHistory, setApprovalHistory] = useState<ApprovalHistoryItem[]>([]);
  const [lanApproverStatus, setLanApproverStatus] = useState<LanApproverStatus | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);

  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [clipboardTimer, setClipboardTimer] = useState<{
    expiresAt: number;
    totalMs: number;
  } | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const notify = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!detectedBioKeyPort) {
      return;
    }
    if (!bioKeyPort.trim() || !bioDevices.some((d) => d.path === bioKeyPort)) {
      setBioKeyPort(detectedBioKeyPort);
    }
  }, [bioDevices, bioKeyPort, detectedBioKeyPort]);

  useEffect(() => {
    if (!token || !status || status.locked) {
      return;
    }
    const timer = window.setInterval(() => {
      void client
        .pendingApprovals()
        .then((items) => setPendingApprovals(items))
        .catch(() => null);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [client, token, status]);

  useEffect(() => {
    if (nav !== 'biometrics') {
      return;
    }
    const port = bioKeyPort.trim();
    if (!port || port !== detectedBioKeyPort || bioKeyAutoProbedRef.current === port) {
      return;
    }
    bioKeyAutoProbedRef.current = port;
    let active = true;
    setBioKeyBusy(true);
    client
      .probeBioKey(port, bioKeyBaudRef.current)
      .then((info) => {
        if (!active) {
          return;
        }
        setBioKeyInfo(info);
        setBioKeyBaud(info.baud_rate);
      })
      .catch(() => {
        if (active) {
          setBioKeyInfo(null);
        }
      })
      .finally(() => {
        setBioKeyBusy(false);
      });
    return () => {
      active = false;
    };
  }, [nav, bioKeyPort, detectedBioKeyPort, client]);

  useEffect(() => {
    if (!toast) {
      return;
    }
    const timer = window.setTimeout(() => setToast(null), 2600);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (!clipboardTimer) {
      return;
    }
    const timer = window.setInterval(() => {
      const now = Date.now();
      if (now >= clipboardTimer.expiresAt) {
        setClipboardTimer(null);
      } else {
        setNowMs(now);
      }
    }, 50);
    return () => window.clearInterval(timer);
  }, [clipboardTimer]);

  const refreshIntegrations = useCallback(async () => {
    if (!tauriInvoke) {
      return;
    }
    try {
      const [bList, cStat] = await Promise.all([
        tauriInvoke<BrowserIntegrationStatus[]>('get_browser_integrations'),
        tauriInvoke<CliAndSkillStatus>('get_cli_and_skill_status')
      ]);
      setBrowsers(bList);
      setCliStatus(cStat);
    } catch {
      return;
    }
  }, [tauriInvoke]);

  const refresh = useCallback(async () => {
    if (!token) {
      return;
    }
    try {
      const st = await client.status();
      setStatus(st);
      if (tauriInvoke) {
        void tauriInvoke('sync_tray_lock_state', { locked: st.locked }).catch(() => null);
      }
      setDbPath(st.db_path);
      setKeyfilePath(st.keyfile_path);
      if (st.keyfile_path && !unlockKeyfile) {
        setUnlockKeyfile(st.keyfile_path);
      }
      setError(null);
      const devices = await client.biometricDevices().catch(() => []);
      setBioDevices(devices);
      if (devices.some((d) => d.driver === 'biokey_hid')) {
        const hidInfo = await client.bioKeyHidStatus().catch(() => null);
        if (hidInfo) {
          setBioKeyHidEndpoints(hidInfo.endpoints);
        }
      } else {
        setBioKeyHidEndpoints([]);
      }
      const [sStat, bStat, lanStat] = await Promise.all([
        client.syncStatus().catch(() => null),
        client.backupStatus().catch(() => null),
        client.lanApproverStatus().catch(() => null)
      ]);
      setSyncStatus(sStat);
      setBackupStatus(bStat);
      if (lanStat) {
        setLanApproverStatus(lanStat);
      }

      if (!st.locked) {
        const [groups, list, leaseList, pendingList, histList, audit] = await Promise.all([
          client.listGroups(),
          client.listEntries(true),
          client.cliLeases().catch(() => []),
          client.pendingApprovals().catch(() => []),
          client.approvalHistory().catch(() => []),
          client.auditEvents().catch(() => [])
        ]);
        setGroupRoot(groups);
        setEntries(list);
        setLeases(leaseList);
        setPendingApprovals(pendingList);
        setApprovalHistory(histList);
        setAuditEvents(audit);
        if (!wasUnlockedRef.current) {
          wasUnlockedRef.current = true;
          setNav(`group:${groups.uuid}`);
          setExpandedGroups(new Set());
        }
      } else {
        wasUnlockedRef.current = false;
        setGroupRoot(null);
        setEntries([]);
        setSearchResults(null);
        setQuickPickSearch(null);
        setSelectedUuid(null);
        setDetail(null);
        setLiveTotp(null);
        setSelectedHistory(null);
        setAttachmentPreview(null);
        setLoadedSshOpen(false);
        setLoadedSshEntries([]);
        setEditorMode('view');
        setEntryModalOpen(false);
        setAddingGroup(false);
        const audit = await client.auditEvents().catch(() => []);
        setAuditEvents(audit);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tRef.current('无法连接本地 WirePass 守护进程', 'Unable to connect to local WirePass daemon')
      );
    }
  }, [client, token, unlockKeyfile]);

  const handleCheckUpdate = useCallback(
    async (silent = false) => {
      if (!tauriInvoke) {
        return;
      }
      if (!silent) {
        setCheckingUpdate(true);
        setError(null);
      }
      try {
        const res = await tauriInvoke<UpdateCheckResult>('check_app_update');
        setUpdateInfo(res);
        if (!silent) {
          notify(
            res.update_available
              ? tRef.current(`发现新版本 v${res.latest_version}`, `Update available: v${res.latest_version}`)
              : tRef.current('当前已是最新版本', 'You are up to date')
          );
        }
      } catch (err) {
        if (!silent) {
          setError(typeof err === 'string' ? err : tRef.current('检查更新失败', 'Failed to check for updates'));
        }
      } finally {
        if (!silent) {
          setCheckingUpdate(false);
        }
      }
    },
    [tauriInvoke, notify]
  );

  useEffect(() => {
    const onProgress = (ev: Event) => {
      const custom = ev as CustomEvent<UpdateDownloadProgress>;
      if (custom.detail && typeof custom.detail.stage === 'string') {
        setUpdateProgress(custom.detail);
      }
    };
    window.addEventListener('wirepass-update-progress', onProgress);
    return () => window.removeEventListener('wirepass-update-progress', onProgress);
  }, []);

  const handleInstallUpdate = useCallback(async () => {
    if (!tauriInvoke || !updateInfo?.download_url) {
      return;
    }
    setInstallingUpdate(true);
    setError(null);
    setUpdateProgress({
      stage: 'connecting',
      downloaded_bytes: 0,
      total_bytes: null,
      percent: null,
      speed_bytes_per_sec: 0,
      message: null
    });
    try {
      const msg = await tauriInvoke<string>('install_app_update', {
        downloadUrl: updateInfo.download_url,
        assetName: updateInfo.asset_name,
        expectedSha256: updateInfo.asset_sha256
      });
      notify(msg);
    } catch (err) {
      if (err === 'update_cancelled') {
        notify(tRef.current('已取消下载更新', 'Update download cancelled'));
      } else {
        const msg = typeof err === 'string' ? err : tRef.current('更新失败', 'Update failed');
        setUpdateProgress({
          stage: 'error',
          downloaded_bytes: 0,
          total_bytes: null,
          percent: null,
          speed_bytes_per_sec: 0,
          message: msg
        });
        setError(msg);
      }
    } finally {
      setInstallingUpdate(false);
    }
  }, [tauriInvoke, updateInfo, notify]);

  const handleCancelUpdate = useCallback(async () => {
    if (!tauriInvoke) {
      return;
    }
    await tauriInvoke('cancel_app_update').catch(() => null);
  }, [tauriInvoke]);

  const handleOpenReleasePage = useCallback(
    async (url: string) => {
      if (!tauriInvoke) {
        window.open(url, '_blank', 'noopener,noreferrer');
        return;
      }
      try {
        await tauriInvoke('open_external_url', { url });
      } catch (err) {
        setError(typeof err === 'string' ? err : tRef.current('无法打开发布页', 'Failed to open release page'));
      }
    },
    [tauriInvoke]
  );

  useEffect(() => {
    if (!tauriInvoke) {
      return;
    }
    let active = true;
    setBooting(true);
    void tauriInvoke<BootstrapResponse>('bootstrap_desktop')
      .then((res) => {
        if (!active) {
          return;
        }
        setSuggestedKdbxFiles(res.suggested_kdbx_files);
        setDefaultDbPath(res.default_db_path);
        setDbPath(res.db_path);
        setKeyfilePath(res.keyfile_path);
        setUnlockKeyfile(res.keyfile_path ?? '');
        setSshAgentSocket(res.ssh_agent_socket);
        setSettings({ ...DEFAULT_SETTINGS, ...res.settings });
        onSyncLocale(res.settings.language, res.system_locale ?? undefined);
        if (res.permission_error) {
          setError(res.permission_error);
        } else if (res.shortcut_conflict) {
          setShortcutConflict(res.shortcut_conflict);
          setError(res.shortcut_conflict);
        } else {
          setShortcutConflict(null);
        }
        if (res.mode === 'ready' && res.token) {
          setDaemonUrl(res.daemon_url);
          setToken(res.token);
          setCanDismissWizard(true);
          if (!initial.forceWizard) {
            setShowWizard(false);
          }
        } else {
          setCanDismissWizard(false);
          setShowWizard(true);
        }
        void refreshIntegrations();
        if (res.settings.auto_check_updates !== false) {
          window.setTimeout(() => {
            void handleCheckUpdate(true);
          }, 3000);
        }
      })
      .catch((err) => {
        if (active) {
          setError(
            typeof err === 'string'
              ? err
              : tRef.current('初始化桌面服务失败', 'Failed to initialize desktop service')
          );
        }
      })
      .finally(() => {
        if (active) {
          setBooting(false);
        }
      });
    return () => {
      active = false;
    };
  }, [tauriInvoke, initial.forceWizard, refreshIntegrations, handleCheckUpdate, onSyncLocale]);

  useEffect(() => {
    if (token) {
      void refresh();
    }
  }, [token, refresh]);

  useEffect(() => {
    setShowPassword(false);
    setSelectedHistory(null);
    setAttachmentPreview(null);
    setAttachmentDragOver(false);
  }, [selectedUuid]);

  useEffect(() => {
    if (!attachmentPreview) {
      setAttachmentPreviewUrl(null);
      setAttachmentPreviewText(null);
      return;
    }
    const bytes = base64ToBytes(attachmentPreview.data_b64);
    if (attachmentPreview.preview_kind === 'text') {
      setAttachmentPreviewUrl(null);
      setAttachmentPreviewText(decodeUtf8(bytes));
      return;
    }
    if (attachmentPreview.preview_kind === 'image' || attachmentPreview.preview_kind === 'pdf') {
      setAttachmentPreviewText(null);
      const blob = new Blob([bytes], {
        type: attachmentPreview.mime_type || 'application/octet-stream'
      });
      const url = URL.createObjectURL(blob);
      setAttachmentPreviewUrl(url);
      return () => {
        URL.revokeObjectURL(url);
      };
    }
    setAttachmentPreviewUrl(null);
    setAttachmentPreviewText(null);
  }, [attachmentPreview]);

  useEffect(() => {
    if (!selectedUuid || !status || status.locked) {
      setDetail(null);
      setLiveTotp(null);
      return;
    }
    let active = true;
    void client
      .getEntry(selectedUuid)
      .then((d) => {
        if (!active) {
          return;
        }
        setDetail(d);
        if (d.totp_code && d.totp_remaining_secs !== null) {
          setLiveTotp({ code: d.totp_code, remaining: d.totp_remaining_secs });
        } else {
          setLiveTotp(null);
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : tRef.current('读取条目失败', 'Failed to load entry'));
        }
      });
    return () => {
      active = false;
    };
  }, [selectedUuid, status, client]);

  useEffect(() => {
    if (!detail || !detail.totp_secret || !liveTotp) {
      return;
    }
    const timer = window.setInterval(() => {
      setLiveTotp((prev) => {
        if (!prev) {
          return null;
        }
        if (prev.remaining <= 1) {
          void client
            .getEntryTotp(detail.uuid)
            .then((next) => setLiveTotp({ code: next.code, remaining: next.remaining_secs }))
            .catch(() => null);
          return { ...prev, remaining: 30 };
        }
        return { ...prev, remaining: prev.remaining - 1 };
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [detail, liveTotp, client]);

  const flatGroups = useMemo(() => flattenGroups(groupRoot), [groupRoot]);
  const isReadOnly = Boolean(status?.read_only);
  const isSearching = query.trim().length > 0;

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed || !token || !status || status.locked) {
      setSearchResults(null);
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      void client
        .listEntries(true, trimmed)
        .then((hits) => {
          if (active) {
            setSearchResults(hits);
          }
        })
        .catch(() => null);
    }, 100);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [query, token, status, client]);

  useEffect(() => {
    const trimmed = quickPickQuery.trim();
    if (!quickPickOpen || !trimmed || !token || !status || status.locked) {
      setQuickPickSearch(null);
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      void client
        .listEntries(false, trimmed)
        .then((hits) => {
          if (active) {
            setQuickPickSearch(hits.slice(0, 16));
          }
        })
        .catch(() => null);
    }, 80);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [quickPickOpen, quickPickQuery, token, status, client]);

  const counts = useMemo(() => {
    let active = 0;
    let ai = 0;
    let trash = 0;
    for (const e of entries) {
      if (e.in_recycle_bin) {
        trash += 1;
      } else {
        active += 1;
        if (e.ai_policy.allow_run || e.ai_policy.allow_proxy) {
          ai += 1;
        }
      }
    }
    return { active, ai, trash };
  }, [entries]);

  const currentGroup = useMemo(() => {
    if (!nav.startsWith('group:')) {
      return null;
    }
    return findGroupByUuid(groupRoot, nav.slice(6));
  }, [nav, groupRoot]);

  const currentAncestors = useMemo(() => {
    if (!currentGroup || !groupRoot) {
      return [];
    }
    return findGroupAncestors(groupRoot, currentGroup.uuid);
  }, [currentGroup, groupRoot]);

  const currentChildFolders = useMemo(() => {
    if (isSearching || !currentGroup) {
      return [];
    }
    return currentGroup.children.filter((c) => !c.is_recycle_bin);
  }, [isSearching, currentGroup]);

  const visibleEntries = useMemo(() => {
    if (isSearching) {
      const hits = searchResults ?? [];
      return hits.filter((e) => {
        if (nav === 'trash') {
          return e.in_recycle_bin;
        }
        if (e.in_recycle_bin) {
          return false;
        }
        if (nav === 'ai') {
          return e.ai_policy.allow_run || e.ai_policy.allow_proxy;
        }
        return true;
      });
    }
    return entries.filter((e) => {
      if (nav === 'trash') {
        return e.in_recycle_bin;
      }
      if (e.in_recycle_bin) {
        return false;
      }
      if (nav === 'ai') {
        return e.ai_policy.allow_run || e.ai_policy.allow_proxy;
      }
      if (nav.startsWith('group:')) {
        return e.group_uuid === nav.slice(6);
      }
      return true;
    });
  }, [entries, nav, isSearching, searchResults]);

  const matchedFolders = useMemo(
    () => (isSearching && nav !== 'ai' ? searchMatchedFolders(groupRoot, query, nav === 'trash') : []),
    [isSearching, nav, groupRoot, query]
  );

  const quickPickFolders = useMemo(
    () =>
      quickPickQuery.trim()
        ? searchMatchedFolders(groupRoot, quickPickQuery, false).slice(0, 6)
        : [],
    [groupRoot, quickPickQuery]
  );

  const quickPickResults = useMemo(() => {
    if (quickPickQuery.trim()) {
      return quickPickSearch ?? [];
    }
    return entries.filter((e) => !e.in_recycle_bin).slice(0, 12);
  }, [entries, quickPickQuery, quickPickSearch]);

  const openFolder = useCallback(
    (uuid: string) => {
      setNav(`group:${uuid}`);
      setEditorMode('view');
      setEntryModalOpen(false);
      const ancestors = findGroupAncestors(groupRoot, uuid);
      const targetNode = findGroupByUuid(groupRoot, uuid);
      const hasChildren = Boolean(
        targetNode && targetNode.children.some((c) => !c.is_recycle_bin)
      );
      if (ancestors.length > 0 || hasChildren) {
        setExpandedGroups((prev) => {
          const next = new Set(prev);
          for (const id of ancestors) {
            if (id !== uuid || hasChildren) {
              next.add(id);
            }
          }
          return next;
        });
      }
    },
    [groupRoot]
  );

  const handleSidebarFolderClick = useCallback(
    (uuid: string, hasChildren: boolean) => {
      const wasAlreadyActive = nav === `group:${uuid}`;
      const ancestors = findGroupAncestors(groupRoot, uuid);
      setNav(`group:${uuid}`);
      setEditorMode('view');
      setEntryModalOpen(false);
      setExpandedGroups((prev) =>
        computeNextExpandedGroupsOnSidebarClick({
          currentExpanded: prev,
          ancestors,
          targetUuid: uuid,
          hasChildren,
          wasAlreadyActive
        })
      );
    },
    [groupRoot, nav]
  );

  const toggleGroupExpanded = useCallback((uuid: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(uuid)) {
        next.delete(uuid);
      } else {
        next.add(uuid);
      }
      return next;
    });
  }, []);

  const openCreateForm = useCallback(() => {
    if (isReadOnly || savingEntryRef.current) {
      return;
    }
    const activeGroupUuid = nav.startsWith('group:')
      ? nav.slice(6)
      : groupRoot?.uuid ?? flatGroups[0]?.uuid ?? '';
    setForm({
      ...EMPTY_FORM,
      urls: [''],
      groupUuid: activeGroupUuid,
      allowRun: false
    });
    setShowFormPassword(false);
    setEditorMode('create');
    setEntryModalOpen(true);
    if (
      nav === 'approvals' ||
      nav === 'biometrics' ||
      nav === 'generator' ||
      nav === 'audit' ||
      nav === 'settings' ||
      nav === 'trash'
    ) {
      setNav(groupRoot ? `group:${groupRoot.uuid}` : 'all');
    }
  }, [isReadOnly, nav, flatGroups, groupRoot]);

  const handleLock = useCallback(
    async (keepSshKeys?: boolean) => {
      try {
        const nextStatus = await client.lock(keepSshKeys);
        setClipboardTimer(null);
        setQuickPickOpen(false);
        await refresh();
        notify(
          nextStatus.ssh_loaded_keys > 0
            ? tRef.current('已锁定数据库，SSH 密钥保持加载', 'Vault locked, SSH keys remain loaded')
            : tRef.current('已锁定数据库', 'Vault locked')
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : tRef.current('锁定失败', 'Failed to lock vault'));
      }
    },
    [client, refresh, notify]
  );

  const handleClearSshKeys = useCallback(async () => {
    try {
      const nextStatus = await client.clearSshKeys();
      setStatus(nextStatus);
      await refresh();
      notify(tRef.current('已清理 SSH 密钥', 'SSH keys cleared'));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : tRef.current('清理 SSH 密钥失败', 'Failed to clear SSH keys')
      );
    }
  }, [client, refresh, notify]);

  useEffect(() => {
    if (!lockMenuOpen) {
      return;
    }
    const onPointerDown = (e: PointerEvent) => {
      if (lockMenuRef.current && !lockMenuRef.current.contains(e.target as Node)) {
        setLockMenuOpen(false);
      }
    };
    window.addEventListener('pointerdown', onPointerDown);
    return () => window.removeEventListener('pointerdown', onPointerDown);
  }, [lockMenuOpen]);

  useEffect(() => {
    if (!entryMenu) {
      return;
    }
    const onPointerDown = (e: PointerEvent) => {
      if (entryMenuRef.current && !entryMenuRef.current.contains(e.target as Node)) {
        setEntryMenu(null);
      }
    };
    const onDismiss = () => setEntryMenu(null);
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('resize', onDismiss);
    window.addEventListener('blur', onDismiss);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('resize', onDismiss);
      window.removeEventListener('blur', onDismiss);
    };
  }, [entryMenu]);

  const isVaultView =
    nav === 'all' || nav === 'ai' || nav === 'trash' || nav.startsWith('group:');
  const entryActionRef = useRef<(action: EntryShortcutAction) => Promise<void>>(async () => {});
  entryActionRef.current = async (action: EntryShortcutAction) => {
    if (action === 'focus_search') {
      const searchEl = document.getElementById('vault-search-input') as HTMLInputElement | null;
      searchEl?.focus();
      searchEl?.select();
      return;
    }
    if (action === 'select_next' || action === 'select_prev') {
      const nextUuid = computeAdjacentEntryUuid(
        visibleEntries.map((item) => item.uuid),
        selectedUuid,
        action === 'select_next' ? 'next' : 'prev'
      );
      if (nextUuid) {
        setSelectedUuid(nextUuid);
        setEditorMode('view');
        window.requestAnimationFrame(() => {
          const el = document.querySelector<HTMLButtonElement>(`[data-entry-uuid="${nextUuid}"]`);
          el?.scrollIntoView({ block: 'nearest' });
          if (document.activeElement?.id !== 'vault-search-input') {
            el?.focus({ preventScroll: true });
          }
        });
      }
      return;
    }
    if (!selectedUuid) {
      return;
    }
    const target =
      detail && detail.uuid === selectedUuid
        ? detail
        : await client.getEntry(selectedUuid).catch(() => null);
    if (!target) {
      return;
    }
    if (action === 'copy_password') {
      if (target.password) {
        await handleCopy(target.password, t('已复制密码', 'Password copied'), true);
      } else {
        notify(t('该条目没有密码', 'Entry has no password'));
      }
      return;
    }
    if (action === 'copy_username') {
      if (target.username) {
        await handleCopy(target.username, t('已复制账号', 'Username copied'));
      } else {
        notify(t('该条目没有账号', 'Entry has no username'));
      }
      return;
    }
    if (action === 'copy_totp') {
      if (!target.totp_secret) {
        notify(t('该条目没有验证码', 'Entry has no TOTP'));
        return;
      }
      const code =
        detail?.uuid === target.uuid && liveTotp?.code
          ? liveTotp.code
          : target.totp_code ??
            (await client
              .getEntryTotp(target.uuid)
              .then((res) => res.code)
              .catch(() => ''));
      if (code) {
        await handleCopy(code, t('已复制 2FA 验证码', '2FA code copied'), true);
      }
      return;
    }
    if (action === 'copy_url') {
      const primaryUrl = getEntryUrls(target)[0];
      if (primaryUrl) {
        await handleCopy(primaryUrl, t('已复制网址', 'URL copied'));
      } else {
        notify(t('该条目没有网址', 'Entry has no URL'));
      }
      return;
    }
    if (action === 'open_url') {
      const primaryUrl = getEntryUrls(target)[0];
      if (!primaryUrl) {
        notify(t('该条目没有网址', 'Entry has no URL'));
        return;
      }
      await handleOpenEntryUrl(primaryUrl);
      return;
    }
    if (action === 'edit_entry') {
      if (!isReadOnly && !savingEntryRef.current) {
        setForm(formFromDetail(target));
        setShowFormPassword(false);
        setEditorMode('edit');
        setEntryModalOpen(true);
      }
      return;
    }
    if (action === 'clone_entry') {
      if (!isReadOnly && nav !== 'trash' && !savingEntryRef.current) {
        await handleCloneEntry(target);
      }
      return;
    }
    if (action === 'delete_entry' && !isReadOnly && nav !== 'trash' && !savingEntryRef.current) {
      await handleDeleteEntry(target.uuid, false);
    }
  };

  const entryShortcutReady =
    !showWizard &&
    isVaultView &&
    Boolean(status && !status.locked) &&
    editorMode === 'view' &&
    !quickPickOpen &&
    !pwGenState.open &&
    !entryMenu &&
    !attachmentPreview &&
    !selectedHistory &&
    !loadedSshOpen &&
    !addingGroup;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (entryMenu) {
          setEntryMenu(null);
        } else if (pwGenState.open) {
          setPwGenState({ open: false });
        } else if (attachmentPreview) {
          setAttachmentPreview(null);
        } else if (selectedHistory) {
          setSelectedHistory(null);
        } else if (loadedSshOpen) {
          setLoadedSshOpen(false);
        } else if (lockMenuOpen) {
          setLockMenuOpen(false);
        } else if (quickPickOpen) {
          setQuickPickOpen(false);
        } else if (editorMode === 'edit' && !savingEntryRef.current) {
          setEditorMode('view');
        } else if (editorMode === 'create' && !savingEntryRef.current) {
          setEditorMode('view');
          setEntryModalOpen(false);
        } else if (entryModalOpen && !savingEntryRef.current) {
          setEntryModalOpen(false);
        }
        return;
      }
      if (isCloseWindowShortcut(e, isMacPlatform())) {
        if (tauriInvoke) {
          e.preventDefault();
          void tauriInvoke('hide_or_close_window').catch(() => null);
        }
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key === ',') {
        e.preventDefault();
        setShowWizard(false);
        setNav('settings');
        return;
      }
      if (matchesShortcut(e, settings.quick_pick_shortcut) && status && !status.locked) {
        e.preventDefault();
        setQuickPickQuery('');
        setQuickPickOpen(true);
        return;
      }
      if (matchesShortcut(e, settings.new_entry_shortcut) && status && !status.locked) {
        e.preventDefault();
        openCreateForm();
        return;
      }
      if (matchesShortcut(e, settings.lock_shortcut) && status && !status.locked) {
        e.preventDefault();
        void handleLock();
        return;
      }
      if (!entryShortcutReady) {
        return;
      }
      const targetEl = e.target as HTMLElement | null;
      const entryAction = resolveEntryShortcut(e, {
        isMac: isMacPlatform(),
        hasSelectedEntry: Boolean(selectedUuid),
        isEditableTarget: isEditableTargetElement(e.target),
        isSearchInput: targetEl?.id === 'vault-search-input',
        hasTextSelection: hasActiveTextSelection(),
        isReadOnly,
        inTrash: nav === 'trash'
      });
      if (entryAction) {
        e.preventDefault();
        void entryActionRef.current(entryAction);
      }
    };
    const onCopy = (e: ClipboardEvent) => {
      if (!entryShortcutReady) {
        return;
      }
      if (
        shouldInterceptCopyEvent({
          hasSelectedEntry: Boolean(selectedUuid),
          isEditableTarget: isEditableTargetElement(e.target),
          hasTextSelection: hasActiveTextSelection()
        })
      ) {
        e.preventDefault();
        void entryActionRef.current('copy_password');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('copy', onCopy);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('copy', onCopy);
    };
  }, [
    settings,
    status,
    attachmentPreview,
    selectedHistory,
    loadedSshOpen,
    lockMenuOpen,
    quickPickOpen,
    entryMenu,
    pwGenState.open,
    editorMode,
    entryModalOpen,
    openCreateForm,
    handleLock,
    entryShortcutReady,
    selectedUuid,
    isReadOnly,
    nav
  ]);

  const unlockFocusStateRef = useRef({
    booting: false,
    showWizard: false,
    isVaultView: true,
    isLocked: true,
    passwordGeneratorOpen: false
  });
  unlockFocusStateRef.current = {
    booting,
    showWizard,
    isVaultView,
    isLocked: !status || status.locked,
    passwordGeneratorOpen: pwGenState.open
  };
  const unlockFocusTimersRef = useRef<number[]>([]);
  const userTypedUnlockRef = useRef(false);

  const cancelUnlockFocusTimers = useCallback(() => {
    for (const id of unlockFocusTimersRef.current) {
      window.clearTimeout(id);
    }
    unlockFocusTimersRef.current = [];
  }, []);

  const scheduleUnlockPasswordFocus = useCallback(
    (force = false, rebind = false) => {
      cancelUnlockFocusTimers();
      let didRebind = false;
      const attempt = () => {
        const activeId =
          document.activeElement instanceof HTMLElement ? document.activeElement.id : null;
        if (
          !shouldFocusUnlockPassword({
            ...unlockFocusStateRef.current,
            activeElementId: activeId,
            force
          })
        ) {
          return;
        }
        const el = document.getElementById('unlock-pass') as HTMLInputElement | null;
        if (!el) {
          return;
        }
        if (userTypedUnlockRef.current && document.activeElement === el && document.hasFocus()) {
          return;
        }
        window.focus();
        if (rebind && !didRebind && document.activeElement === el) {
          el.blur();
          didRebind = true;
        }
        el.focus({ preventScroll: true });
        const end = el.value.length;
        try {
          el.setSelectionRange(end, end);
        } catch {
          return;
        }
      };
      window.requestAnimationFrame(attempt);
      unlockFocusTimersRef.current.push(
        window.setTimeout(attempt, 60),
        window.setTimeout(attempt, 180),
        window.setTimeout(attempt, 360)
      );
    },
    [cancelUnlockFocusTimers]
  );

  useEffect(() => {
    return () => {
      cancelUnlockFocusTimers();
    };
  }, [cancelUnlockFocusTimers]);

  useEffect(() => {
    if (!booting && !showWizard && isVaultView && (!status || status.locked) && !pwGenState.open) {
      scheduleUnlockPasswordFocus(true);
    }
  }, [booting, showWizard, isVaultView, status, pwGenState.open, scheduleUnlockPasswordFocus]);

  useEffect(() => {
    const onSummon = () => {
      if (status && !status.locked) {
        setQuickPickQuery('');
        setQuickPickOpen(true);
      } else {
        setShowWizard(false);
        setPwGenState({ open: false });
        setNav('all');
        setWindowActive(true);
        setBioKeyWakeSeq((n) => n + 1);
        unlockFocusStateRef.current = {
          ...unlockFocusStateRef.current,
          showWizard: false,
          isVaultView: true,
          isLocked: true,
          passwordGeneratorOpen: false
        };
        scheduleUnlockPasswordFocus(true, true);
      }
    };
    const onWindowShown = () => {
      setWindowActive(true);
      setBioKeyWakeSeq((n) => n + 1);
      scheduleUnlockPasswordFocus(true, true);
    };
    const onWindowFocused = () => {
      setWindowActive(true);
      scheduleUnlockPasswordFocus(false, true);
    };
    const onOpenSettings = () => {
      setShowWizard(false);
      setNav('settings');
    };
    const onOpenGenerator = () => {
      setShowWizard(false);
      setNav('generator');
    };
    const onNewEntry = () => {
      if (status && !status.locked) {
        openCreateForm();
      }
    };
    const onLockEvent = () => {
      if (status && !status.locked) {
        void handleLock();
      }
    };
    const onStateChanged = () => {
      void refresh();
    };
    const onApprovalRequested = () => {
      setShowWizard(false);
      setNav('approvals');
      void refresh();
    };
    const runIfEntryReady = (action: EntryShortcutAction) => () => {
      if (entryShortcutReady) {
        void entryActionRef.current(action);
      }
    };
    const onEntryCopyPassword = runIfEntryReady('copy_password');
    const onEntryCopyUsername = runIfEntryReady('copy_username');
    const onEntryCopyTotp = runIfEntryReady('copy_totp');
    const onEntryCopyUrl = runIfEntryReady('copy_url');
    const onEntryOpenUrl = runIfEntryReady('open_url');
    const onEntryEdit = runIfEntryReady('edit_entry');
    const onEntryClone = runIfEntryReady('clone_entry');
    window.addEventListener('wirepass-summon', onSummon);
    window.addEventListener('wirepass-quick-pick', onSummon);
    window.addEventListener('wirepass-window-shown', onWindowShown);
    window.addEventListener('wirepass-window-focused', onWindowFocused);
    window.addEventListener('wirepass-open-settings', onOpenSettings);
    window.addEventListener('wirepass-open-generator', onOpenGenerator);
    window.addEventListener('wirepass-new-entry', onNewEntry);
    window.addEventListener('wirepass-lock', onLockEvent);
    window.addEventListener('wirepass-state-changed', onStateChanged);
    window.addEventListener('wirepass-approval-requested', onApprovalRequested);
    window.addEventListener('wirepass-entry-copy-password', onEntryCopyPassword);
    window.addEventListener('wirepass-entry-copy-username', onEntryCopyUsername);
    window.addEventListener('wirepass-entry-copy-totp', onEntryCopyTotp);
    window.addEventListener('wirepass-entry-copy-url', onEntryCopyUrl);
    window.addEventListener('wirepass-entry-open-url', onEntryOpenUrl);
    window.addEventListener('wirepass-entry-edit', onEntryEdit);
    window.addEventListener('wirepass-entry-clone', onEntryClone);
    return () => {
      window.removeEventListener('wirepass-summon', onSummon);
      window.removeEventListener('wirepass-quick-pick', onSummon);
      window.removeEventListener('wirepass-window-shown', onWindowShown);
      window.removeEventListener('wirepass-window-focused', onWindowFocused);
      window.removeEventListener('wirepass-open-settings', onOpenSettings);
      window.removeEventListener('wirepass-open-generator', onOpenGenerator);
      window.removeEventListener('wirepass-new-entry', onNewEntry);
      window.removeEventListener('wirepass-lock', onLockEvent);
      window.removeEventListener('wirepass-state-changed', onStateChanged);
      window.removeEventListener('wirepass-approval-requested', onApprovalRequested);
      window.removeEventListener('wirepass-entry-copy-password', onEntryCopyPassword);
      window.removeEventListener('wirepass-entry-copy-username', onEntryCopyUsername);
      window.removeEventListener('wirepass-entry-copy-totp', onEntryCopyTotp);
      window.removeEventListener('wirepass-entry-copy-url', onEntryCopyUrl);
      window.removeEventListener('wirepass-entry-open-url', onEntryOpenUrl);
      window.removeEventListener('wirepass-entry-edit', onEntryEdit);
      window.removeEventListener('wirepass-entry-clone', onEntryClone);
    };
  }, [
    status,
    openCreateForm,
    handleLock,
    refresh,
    entryShortcutReady,
    openPasswordGenerator,
    scheduleUnlockPasswordFocus
  ]);

  async function handleCopy(text: string, label?: string, concealed = false) {
    if (concealed && !text) {
      return;
    }
    const resolvedLabel = label ?? t('已复制', 'Copied');
    try {
      if (concealed && token) {
        const secs = Math.max(5, settings.clipboard_clear_secs);
        await client.copyConcealed(text, secs);
        const now = Date.now();
        setNowMs(now);
        setClipboardTimer({ expiresAt: now + secs * 1000, totalMs: secs * 1000 });
        notify(resolvedLabel);
      } else {
        await navigator.clipboard.writeText(text);
        notify(resolvedLabel);
      }
    } catch {
      try {
        await navigator.clipboard.writeText(text);
        notify(resolvedLabel);
      } catch {
        setError(t('复制失败，请检查系统剪贴板权限', 'Copy failed. Check system clipboard permissions.'));
      }
    }
  }

  async function handleClearClipboardNow() {
    setClipboardTimer(null);
    if (token) {
      await client.clearClipboard().catch(() => null);
    }
    await navigator.clipboard.writeText('').catch(() => null);
    notify(t('已清空剪贴板', 'Clipboard cleared'));
  }

  const stopBioKeyListening = useCallback(() => {
    const ctrl = bioKeyAbortRef.current;
    bioKeyAbortRef.current = null;
    if (ctrl) {
      ctrl.abort();
      if (token) {
        void client.cancelBioKey().catch(() => null);
      }
    }
    setUnlockingSlotId(null);
  }, [client, token]);

  const startBioKeyUnlock = useCallback(
    async (slot: QuickUnlockSlotInfo, autoTriggered: boolean) => {
      if (bioKeyAbortRef.current) {
        return;
      }
      const ctrl = new AbortController();
      bioKeyAbortRef.current = ctrl;
      setUnlockingSlotId(slot.slot_id);
      if (!autoTriggered) {
        setError(null);
      }
      try {
        await client.unlockBioKey(
          slot.slot_id,
          unlockReadOnly,
          undefined,
          undefined,
          ctrl.signal,
          bioKeyMode,
          detectedBioKeyHid?.serial_number ?? undefined
        );
        if (bioKeyAbortRef.current === ctrl) {
          bioKeyAbortRef.current = null;
        }
        setUnlockingSlotId(null);
        setBioKeyHidLive(null);
        await refresh();
        notify(
          unlockReadOnly
            ? t('已只读打开数据库', 'Vault opened in read-only mode')
            : t('BioKey 指纹解锁成功', 'Unlocked with BioKey')
        );
      } catch (err) {
        if (bioKeyAbortRef.current === ctrl) {
          bioKeyAbortRef.current = null;
        }
        setUnlockingSlotId(null);
        setBioKeyHidLive(null);
        const msg = err instanceof Error ? err.message : '';
        const isAbort =
          ctrl.signal.aborted ||
          (err instanceof DOMException && err.name === 'AbortError') ||
          msg.includes('biokey_cancelled');
        if (isAbort) {
          return;
        }
        const isTimeout = msg.toLowerCase().includes('timed out');
        if (autoTriggered && isTimeout) {
          return;
        }
        setError(
          msg ||
            t('BioKey 指纹解锁失败，请重试或使用主密码', 'BioKey unlock failed. Retry or use master password.')
        );
      }
    },
    [bioKeyMode, client, detectedBioKeyHid, notify, refresh, t, unlockReadOnly]
  );

  useEffect(() => {
    if (!unlockingSlotId || !token) {
      setBioKeyHidLive(null);
      return;
    }
    let cancelled = false;
    const poll = () => {
      void client
        .bioKeyHidStatus()
        .then((res) => {
          if (!cancelled) {
            setBioKeyHidLive(res.live);
          }
        })
        .catch(() => null);
    };
    poll();
    const timer = window.setInterval(poll, 300);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [client, token, unlockingSlotId]);

  useEffect(() => {
    const onFocus = () => {
      setWindowActive(true);
      setBioKeyWakeSeq((n) => n + 1);
      scheduleUnlockPasswordFocus(false, true);
    };
    const onBlur = () => {
      setWindowActive(false);
      userTypedUnlockRef.current = false;
      stopBioKeyListening();
      if (document.activeElement instanceof HTMLElement && document.activeElement.id === 'unlock-pass') {
        document.activeElement.blur();
      }
    };
    const onVisibility = () => {
      if (document.hidden) {
        setWindowActive(false);
        userTypedUnlockRef.current = false;
        stopBioKeyListening();
        if (document.activeElement instanceof HTMLElement && document.activeElement.id === 'unlock-pass') {
          document.activeElement.blur();
        }
      } else {
        setWindowActive(true);
        setBioKeyWakeSeq((n) => n + 1);
        scheduleUnlockPasswordFocus(false, true);
      }
    };
    window.addEventListener('focus', onFocus);
    window.addEventListener('blur', onBlur);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.removeEventListener('focus', onFocus);
      window.removeEventListener('blur', onBlur);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [stopBioKeyListening, scheduleUnlockPasswordFocus]);

  useEffect(() => {
    const locked = Boolean(status?.locked);
    if (locked && !wasLockedRef.current) {
      setBioKeyWakeSeq((n) => n + 1);
    }
    wasLockedRef.current = locked;
  }, [status?.locked]);

  useEffect(() => {
    const isVaultTab =
      nav === 'all' || nav === 'ai' || nav === 'trash' || nav.startsWith('group:');
    const biokeySlot = status?.quick_unlock_slots.find((s) => s.provider === 'biokey') ?? null;
    if (!isVaultTab || showWizard || !status?.locked || !windowActive || !biokeySlot) {
      if (bioKeyAbortRef.current) {
        stopBioKeyListening();
      }
      return;
    }
    if (unlocking || bioKeyAbortRef.current !== null) {
      return;
    }
    if (autoBioKeyWakeHandledRef.current === bioKeyWakeSeq) {
      return;
    }
    autoBioKeyWakeHandledRef.current = bioKeyWakeSeq;
    void startBioKeyUnlock(biokeySlot, true);
  }, [
    nav,
    showWizard,
    status?.locked,
    status?.quick_unlock_slots,
    windowActive,
    bioKeyWakeSeq,
    unlocking,
    startBioKeyUnlock,
    stopBioKeyListening
  ]);

  useEffect(() => {
    return () => {
      stopBioKeyListening();
    };
  }, [stopBioKeyListening]);

  async function handleUnlock() {
    if (!masterPass && !unlockKeyfile.trim()) {
      setError(t('请输入主密码或选择密钥文件', 'Enter a master password or choose a keyfile'));
      return;
    }
    stopBioKeyListening();
    setUnlocking(true);
    setError(null);
    try {
      await client.unlock(masterPass || null, unlockKeyfile.trim() || null, true, unlockReadOnly);
      setMasterPass('');
      await refresh();
      notify(
        unlockReadOnly
          ? t('已只读打开数据库', 'Vault opened in read-only mode')
          : t('数据库已解锁', 'Vault unlocked')
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('解锁失败，请核对主密码或密钥文件', 'Unlock failed. Verify your master password or keyfile.')
      );
    } finally {
      setUnlocking(false);
    }
  }

  async function handleQuickUnlock(slot: QuickUnlockSlotInfo) {
    if (slot.provider === 'biokey') {
      if (unlockingSlotId === slot.slot_id) {
        stopBioKeyListening();
        return;
      }
      await startBioKeyUnlock(slot, false);
      return;
    }
    setUnlocking(true);
    setUnlockingSlotId(slot.slot_id);
    setError(null);
    try {
      await client.quickUnlock(slot.slot_id, undefined, unlockReadOnly);
      await refresh();
      notify(
        unlockReadOnly
          ? t('已只读打开数据库', 'Vault opened in read-only mode')
          : t('生物识别解锁成功', 'Unlocked with biometrics')
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('快速解锁失败，请使用主密码', 'Quick unlock failed. Use your master password.')
      );
    } finally {
      setUnlocking(false);
      setUnlockingSlotId(null);
    }
  }

  async function handleProbeBioKey() {
    const port = bioKeyPort.trim();
    if (!port) {
      setBioKeyMsg(t('请先填写串口路径', 'Enter a serial port path first'));
      return;
    }
    setBioKeyBusy(true);
    setBioKeyMsg(null);
    try {
      const info = await client.probeBioKey(port, bioKeyBaud);
      setBioKeyInfo(info);
      setBioKeyBaud(info.baud_rate);
      const slotSummary = info.slots.length > 0 ? info.slots.map((s) => `#${s}`).join(' ') : '-';
      setBioKeyMsg(
        t(
          `已连接 · 已录 ${info.template_count}/${info.capacity} · 槽位 ${slotSummary}`,
          `Connected · Enrolled ${info.template_count}/${info.capacity} · Slots ${slotSummary}`
        )
      );
    } catch (err) {
      setBioKeyInfo(null);
      setBioKeyMsg(err instanceof Error ? err.message : t('BioKey 检测失败', 'BioKey probe failed'));
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleTestBioKeyLed() {
    const port = bioKeyPort.trim();
    if (!port) {
      setBioKeyMsg(t('请先填写串口路径', 'Enter a serial port path first'));
      return;
    }
    setBioKeyBusy(true);
    setBioKeyMsg(null);
    try {
      await client.testBioKeyLed(port, bioKeyBaud, 'breathing', 'cyan', 0x60, 2);
      setBioKeyMsg(t('已触发 BioKey 环形灯', 'BioKey Aura LED ring triggered'));
    } catch (err) {
      setBioKeyMsg(err instanceof Error ? err.message : t('灯环测试失败', 'Aura LED test failed'));
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleEnrollBioKeyFinger() {
    const port = bioKeyPort.trim();
    if (!port) {
      setBioKeyMsg(t('请先填写串口路径', 'Enter a serial port path first'));
      return;
    }
    const rawSlot = bioKeySlotInput.trim();
    let requestedSlot: number | null = null;
    if (rawSlot !== '') {
      const parsed = Number(rawSlot);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 199) {
        setBioKeyMsg(t('槽位编号须为 0-199 或留空自动分配', 'Slot must be 0-199 or blank for auto'));
        return;
      }
      requestedSlot = parsed;
    }
    setBioKeyBusy(true);
    setBioKeyMsg(
      t(
        '请用同一根手指按压 6 次，每次完全抬起…',
        'Press the same finger 6 times, lifting fully each time…'
      )
    );
    try {
      const res = await client.enrollBioKeyFinger(port, bioKeyBaud, requestedSlot);
      setBioKeyInfo(res.device);
      if (res.enrolled_slot !== null) {
        setBioKeySlotInput(String(res.enrolled_slot));
      }
      const slotLabel = res.enrolled_slot !== null ? `#${res.enrolled_slot}` : '';
      setBioKeyMsg(
        t(
          `指纹槽位 ${slotLabel} 已录入 · 总模板 ${res.device.template_count}/${res.device.capacity}`,
          `Finger slot ${slotLabel} enrolled · Templates ${res.device.template_count}/${res.device.capacity}`
        )
      );
    } catch (err) {
      setBioKeyMsg(err instanceof Error ? err.message : t('指纹录入失败', 'Finger enrollment failed'));
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleDeleteBioKeyFinger() {
    const port = bioKeyPort.trim();
    if (!port) {
      setBioKeyMsg(t('请先填写串口路径', 'Enter a serial port path first'));
      return;
    }
    const rawSlot = bioKeySlotInput.trim();
    const parsed = Number(rawSlot);
    if (rawSlot === '' || !Number.isInteger(parsed) || parsed < 0 || parsed > 199) {
      setBioKeyMsg(t('请先选择要删除的指纹槽位编号', 'Select a finger slot to delete first'));
      return;
    }
    setBioKeyBusy(true);
    setBioKeyMsg(null);
    try {
      const info = await client.deleteBioKeyFinger(port, bioKeyBaud, parsed);
      setBioKeyInfo(info);
      setBioKeySlotInput('');
      setBioKeyMsg(
        t(
          `已删除槽位 #${parsed} · 总模板 ${info.template_count}/${info.capacity}`,
          `Deleted slot #${parsed} · Templates ${info.template_count}/${info.capacity}`
        )
      );
    } catch (err) {
      setBioKeyMsg(err instanceof Error ? err.message : t('删除指纹失败', 'Delete finger failed'));
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleTestBioKeyHid() {
    setBioKeyBusy(true);
    setBioKeyMsg(
      t('已进入 HID 智能监听，请抬手后轻触传感器…', 'HID Smart Mode active. Lift then touch sensor…')
    );
    try {
      const res = await client.identifyBioKeyHid(detectedBioKeyHid?.serial_number ?? undefined, 25);
      setBioKeyMsg(
        t(
          `HID 识别成功 · 槽位 #${res.slot_id} · 分数 ${res.score} · 设备 ${res.serial}`,
          `HID matched · Slot #${res.slot_id} · Score ${res.score} · Device ${res.serial}`
        )
      );
    } catch (err) {
      setBioKeyMsg(
        err instanceof Error ? err.message : t('HID 智能识别失败', 'HID Smart identify failed')
      );
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleBindBioKey() {
    const port = bioKeyPort.trim();
    const hidSerial = detectedBioKeyHid?.serial_number ?? undefined;
    if (!port && !hidSerial) {
      setBioKeyMsg(
        t(
          '未检测到 BioKey 串口或 HID 智能接口',
          'No BioKey serial port or HID Smart interface detected'
        )
      );
      return;
    }
    setBioKeyBusy(true);
    setError(null);
    setBioKeyMsg(
      !port
        ? t('请轻触 BioKey 指纹传感器完成 HID 绑定…', 'Touch BioKey sensor to complete HID binding…')
        : null
    );
    try {
      const res = await client.bindBioKey(
        port || null,
        bioKeyBaud,
        'BioKey',
        hidSerial ?? null,
        bioKeyMode
      );
      setBioKeyInfo(res.device);
      await refresh();
      setBioKeyMsg(
        t(
          `绑定完成 · 已关联 ${res.bound_slots.length} 个指纹槽位`,
          `Bound · Linked ${res.bound_slots.length} finger slot(s)`
        )
      );
      notify(t('已绑定 BioKey 快速解锁', 'BioKey quick unlock bound'));
    } catch (err) {
      const msg = err instanceof Error ? err.message : t('绑定 BioKey 失败', 'BioKey binding failed');
      setBioKeyMsg(msg);
      setError(msg);
    } finally {
      setBioKeyBusy(false);
    }
  }

  async function handleOpenEntryUrl(rawUrl: string) {
    const trimmedUrl = rawUrl.trim();
    if (!trimmedUrl) {
      return;
    }
    const lowerUrl = trimmedUrl.toLowerCase();
    const targetUrl =
      lowerUrl.startsWith('http://') || lowerUrl.startsWith('https://')
        ? trimmedUrl
        : `https://${trimmedUrl}`;
    await handleOpenReleasePage(targetUrl);
  }

  async function handleSaveEntry() {
    if (isReadOnly || savingEntryRef.current) {
      return;
    }
    if (!form.title.trim()) {
      setError(t('请填写条目标题', 'Entry title is required'));
      return;
    }
    const tags = form.tagsText
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const allowedHosts = form.allowedHostsText
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const urls = normalizeEntryUrls(form.urls);
    const aiPolicy: AiEntryPolicy = {
      allow_run: form.allowRun,
      allow_proxy: form.allowProxy,
      allowed_hosts: allowedHosts,
      inject_header: form.injectHeader.trim() || null,
      require_biometric: form.requireBiometric
    };
    const payload: EntryMutationInput = {
      group_uuid: form.groupUuid || null,
      title: form.title.trim(),
      username: form.username,
      password: form.password,
      url: urls[0] ?? '',
      urls,
      notes: form.notes,
      tags,
      totp_secret: form.totpSecret.trim() || null,
      ssh_private_key: form.sshPrivateKey.trim() || null,
      ai_policy: aiPolicy
    };

    savingEntryRef.current = true;
    setSavingEntry(true);
    try {
      setError(null);
      const isEdit = editorMode === 'edit' && Boolean(detail);
      const saved =
        isEdit && detail
          ? await client.updateEntry(detail.uuid, payload)
          : await client.createEntry(payload);
      setEditorMode('view');
      await refresh();
      setSelectedUuid(saved.uuid);
      setDetail(saved);
      notify(isEdit ? t('已更新', 'Updated') : t('已新建', 'Created'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('保存条目失败', 'Failed to save entry'));
    } finally {
      savingEntryRef.current = false;
      setSavingEntry(false);
    }
  }

  async function handleCloneEntry(item: { uuid: string; title: string }) {
    if (isReadOnly || savingEntryRef.current) {
      return;
    }
    savingEntryRef.current = true;
    setSavingEntry(true);
    setEntryMenu(null);
    try {
      setError(null);
      const clonedTitle = t(`${item.title} - 副本`, `${item.title} - Copy`);
      const cloned = await client.cloneEntry(item.uuid, clonedTitle);
      setEditorMode('view');
      await refresh();
      setSelectedUuid(cloned.uuid);
      setDetail(cloned);
      setEntryModalOpen(true);
      notify(t('已克隆条目', 'Entry cloned'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('克隆条目失败', 'Failed to clone entry'));
    } finally {
      savingEntryRef.current = false;
      setSavingEntry(false);
    }
  }

  async function handleDeleteEntry(uuid: string, permanent: boolean) {
    if (isReadOnly || savingEntryRef.current) {
      return;
    }
    savingEntryRef.current = true;
    setSavingEntry(true);
    setEntryMenu(null);
    try {
      await client.deleteEntry(uuid, permanent);
      setSelectedUuid(null);
      setDetail(null);
      setEditorMode('view');
      setEntryModalOpen(false);
      await refresh();
      notify(permanent ? t('已永久删除条目', 'Entry permanently deleted') : t('已移入回收站', 'Moved to Trash'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('删除失败', 'Failed to delete entry'));
    } finally {
      savingEntryRef.current = false;
      setSavingEntry(false);
    }
  }

  async function saveAttachmentData(data: AttachmentDataDto) {
    try {
      if (tauriInvoke) {
        const dest = await tauriInvoke<string | null>('save_attachment_file', {
          suggestedName: data.name,
          dataB64: data.data_b64
        });
        if (dest) {
          notify(t('已保存附件', 'Attachment saved'));
        }
        return;
      }
      const bytes = base64ToBytes(data.data_b64);
      const blob = new Blob([bytes], {
        type: data.mime_type || 'application/octet-stream'
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = data.name;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      notify(t('已保存附件', 'Attachment saved'));
    } catch (err) {
      setError(
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : t('保存附件失败', 'Failed to save attachment')
      );
    }
  }

  async function handleImportAttachmentFiles(files: FileList | File[]) {
    if (!detail || isReadOnly) {
      return;
    }
    const list = Array.from(files);
    if (list.length === 0) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      let latest = detail;
      for (const file of list) {
        if (file.size > MAX_ATTACHMENT_BYTES) {
          throw new Error(t('附件文件超过 50 MB 上限', 'Attachment exceeds 50 MB limit'));
        }
        const buf = await file.arrayBuffer();
        const b64 = bytesToBase64(new Uint8Array(buf));
        latest = await client.putAttachment(detail.uuid, file.name, b64);
      }
      setDetail(latest);
      await refresh();
      notify(
        list.length > 1
          ? t(`已导入 ${list.length} 个附件`, `Imported ${list.length} attachments`)
          : t('已导入附件', 'Attachment imported')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t('导入附件失败', 'Failed to import attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handlePickAttachment() {
    if (!detail || isReadOnly) {
      return;
    }
    if (!tauriInvoke) {
      attachmentInputRef.current?.click();
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const picked = await tauriInvoke<PickedAttachmentFile | null>('pick_attachment_file');
      if (!picked) {
        return;
      }
      const updated = await client.putAttachment(detail.uuid, picked.name, picked.data_b64);
      setDetail(updated);
      await refresh();
      notify(t('已导入附件', 'Attachment imported'));
    } catch (err) {
      setError(
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : t('导入附件失败', 'Failed to import attachment')
      );
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handleViewAttachment(name: string) {
    if (!detail) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const data = await client.getAttachment(detail.uuid, name);
      setAttachmentPreview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('读取附件失败', 'Failed to read attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handleSaveAttachment(name: string) {
    if (!detail) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const data = await client.getAttachment(detail.uuid, name);
      await saveAttachmentData(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('读取附件失败', 'Failed to read attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handleDeleteAttachment(name: string) {
    if (!detail || isReadOnly) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const updated = await client.deleteAttachment(detail.uuid, name);
      setDetail(updated);
      if (attachmentPreview?.name === name) {
        setAttachmentPreview(null);
      }
      await refresh();
      notify(t('已删除附件', 'Attachment deleted'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('删除附件失败', 'Failed to delete attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  function handleOpenHistory(snap: HistoryItemDto) {
    setShowHistoryPassword(false);
    setShowHistoryTotp(false);
    setSelectedHistory(snap);
  }

  async function handleViewHistoryAttachment(index: number, name: string) {
    if (!detail) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const data = await client.getHistoryAttachment(detail.uuid, index, name);
      setAttachmentPreview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('读取历史附件失败', 'Failed to read history attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handleSaveHistoryAttachment(index: number, name: string) {
    if (!detail) {
      return;
    }
    setAttachmentBusy(true);
    setError(null);
    try {
      const data = await client.getHistoryAttachment(detail.uuid, index, name);
      await saveAttachmentData(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('保存历史附件失败', 'Failed to save history attachment'));
    } finally {
      setAttachmentBusy(false);
    }
  }

  async function handleRestoreHistory(index: number) {
    if (!detail || isReadOnly) {
      return;
    }
    setHistoryBusy(true);
    setError(null);
    try {
      const updated = await client.restoreHistory(detail.uuid, index);
      setDetail(updated);
      if (updated.totp_code && updated.totp_remaining_secs !== null) {
        setLiveTotp({ code: updated.totp_code, remaining: updated.totp_remaining_secs });
      } else {
        setLiveTotp(null);
      }
      setSelectedHistory(null);
      await refresh();
      notify(t('已恢复该历史版本', 'History version restored'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('恢复历史版本失败', 'Failed to restore history version'));
    } finally {
      setHistoryBusy(false);
    }
  }

  async function handleDeleteHistory(index: number) {
    if (!detail || isReadOnly) {
      return;
    }
    setHistoryBusy(true);
    setError(null);
    try {
      const updated = await client.deleteHistory(detail.uuid, index);
      setDetail(updated);
      setSelectedHistory(null);
      await refresh();
      notify(t('已删除历史记录', 'History snapshot deleted'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('删除历史记录失败', 'Failed to delete history snapshot'));
    } finally {
      setHistoryBusy(false);
    }
  }

  async function handleToggleEntrySshLoad() {
    if (!detail) {
      return;
    }
    setSshBusy(true);
    setError(null);
    try {
      const updated = detail.ssh_loaded
        ? await client.unloadEntrySshKey(detail.uuid)
        : await client.loadEntrySshKey(detail.uuid);
      setDetail(updated);
      await refresh();
      notify(
        updated.ssh_loaded
          ? t('已加载 SSH 密钥', 'SSH key loaded')
          : t('已卸载 SSH 密钥', 'SSH key unloaded')
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t('切换 SSH 密钥状态失败', 'Failed to update SSH key state'));
    } finally {
      setSshBusy(false);
    }
  }

  async function handleUpdateSshPolicy(nextPolicy: EntrySshPolicy) {
    if (!detail || isReadOnly) {
      return;
    }
    setSshBusy(true);
    setError(null);
    try {
      const updated = await client.setEntrySshPolicy(detail.uuid, nextPolicy);
      setDetail(updated);
      await refresh();
      notify(t('SSH 策略已更新', 'SSH policy updated'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('更新 SSH 策略失败', 'Failed to update SSH policy'));
    } finally {
      setSshBusy(false);
    }
  }

  async function handleOpenLoadedSshModal() {
    if (!status || status.locked) {
      return;
    }
    setLoadedSshOpen(true);
    setLoadedSshLoading(true);
    setError(null);
    try {
      const list = await client.listLoadedSshEntries();
      setLoadedSshEntries(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('读取已加载 SSH 密钥失败', 'Failed to list loaded SSH keys'));
    } finally {
      setLoadedSshLoading(false);
    }
  }

  async function handleUnloadLoadedSsh(uuid: string) {
    setSshBusy(true);
    setError(null);
    try {
      const updated = await client.unloadEntrySshKey(uuid);
      if (detail?.uuid === uuid) {
        setDetail(updated);
      }
      const nextList = await client.listLoadedSshEntries().catch(() => []);
      setLoadedSshEntries(nextList);
      await refresh();
      notify(t('已卸载 SSH 密钥', 'SSH key unloaded'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('卸载 SSH 密钥失败', 'Failed to unload SSH key'));
    } finally {
      setSshBusy(false);
    }
  }

  async function handleClearAllLoadedSsh() {
    setSshBusy(true);
    try {
      await handleClearSshKeys();
      setLoadedSshEntries([]);
      setLoadedSshOpen(false);
    } finally {
      setSshBusy(false);
    }
  }

  function handleJumpToEntry(uuid: string) {
    setNav('all');
    setSelectedUuid(uuid);
    setEditorMode('view');
    setLoadedSshOpen(false);
  }

  async function handleCreateGroup() {
    if (isReadOnly || savingEntryRef.current) {
      if (isReadOnly) {
        setAddingGroup(false);
      }
      return;
    }
    const name = newGroupName.trim();
    if (!name) {
      setAddingGroup(false);
      return;
    }
    const parentUuid = nav.startsWith('group:') ? nav.slice(6) : groupRoot?.uuid ?? null;
    savingEntryRef.current = true;
    setSavingEntry(true);
    try {
      const created = await client.createGroup(name, parentUuid);
      setNewGroupName('');
      setAddingGroup(false);
      if (parentUuid) {
        setExpandedGroups((prev) => new Set(prev).add(parentUuid));
      }
      await refresh();
      setNav(`group:${created.uuid}`);
      notify(t(`已新建分组「${name}」`, `Created group "${name}"`));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('新建分组失败', 'Failed to create group'));
    } finally {
      savingEntryRef.current = false;
      setSavingEntry(false);
    }
  }

  async function handleMergeExternal() {
    try {
      const report = await client.runSync();
      await refresh();
      if (report.action === 'up_to_date') {
        notify(t('已是最新', 'Already up to date'));
      } else if (report.action === 'uploaded') {
        notify(t('已上传至远端', 'Uploaded to remote'));
      } else if (report.action === 'downloaded') {
        notify(t('已从远端更新', 'Updated from remote'));
      } else {
        notify(
          t(
            `同步完成：新增 ${report.entries_added}，更新 ${report.entries_updated}，删除 ${report.entries_deleted}`,
            `Sync complete: ${report.entries_added} added, ${report.entries_updated} updated, ${report.entries_deleted} deleted`
          )
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t('合并同步失败', 'Sync failed'));
    }
  }

  async function handleQuickPickSelect(entry: EntrySummaryDto) {
    try {
      const full = await client.getEntry(entry.uuid);
      if (full.password) {
        await handleCopy(
          full.password,
          t(`已复制「${entry.title}」密码`, `Copied password for "${entry.title}"`),
          true
        );
      }
      setQuickPickOpen(false);
      setSelectedUuid(entry.uuid);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('读取条目失败', 'Failed to load entry'));
    }
  }

  async function handleSaveSettings(next: DesktopSettings) {
    setError(null);
    try {
      if (tauriInvoke) {
        const saved = await tauriInvoke<DesktopSettings>('save_desktop_settings', {
          settings: next
        });
        setSettings(saved);
      } else {
        setSettings(next);
      }
      setPref(normalizeLanguagePref(next.language));
      onSyncLocale(next.language);
      setShortcutConflict(null);
      if (token) {
        const updated = await client
          .updateConfig({
            warm_ttl_secs: next.auto_lock_secs,
            max_distinct_domains_in_window: next.max_domains_per_5s,
            backup_before_save: next.backup_before_save,
            sync_system_ssh_agent: next.ssh_agent_sync_system,
            clear_ssh_agent_on_lock: next.ssh_agent_clear_on_lock
          })
          .catch(() => null);
        if (updated) {
          setStatus(updated);
        }
      }
      notify(t('设置已保存并立即生效', 'Settings saved and applied'));
    } catch (err) {
      const msg =
        typeof err === 'string'
          ? err
          : err instanceof Error
            ? err.message
            : t('保存设置失败', 'Failed to save settings');
      setError(msg);
      if (msg.includes('快捷键') || msg.toLowerCase().includes('shortcut')) {
        setShortcutConflict(msg);
      }
    }
  }

  async function handleInstallBrowserExtension(
    browserId: string,
    extId?: string
  ): Promise<BrowserExtensionInstallResult | null> {
    if (!tauriInvoke) {
      return null;
    }
    try {
      const res = await tauriInvoke<BrowserExtensionInstallResult>('install_browser_extension', {
        browser: browserId,
        extensionId: extId ?? null
      });
      setBrowsers(res.browsers);
      if (res.mode === 'store') {
        notify(t('已在浏览器中打开扩展安装页', 'Opened extension install in browser'));
      } else {
        notify(t('通信桥接已就绪，请按弹窗两步加载内置扩展', 'Native bridge ready. Complete the 2 steps to load the bundled extension.'));
      }
      return res;
    } catch (err) {
      setError(typeof err === 'string' ? err : t('导出浏览器扩展失败', 'Failed to prepare browser extension'));
      return null;
    }
  }

  async function handleOpenFolder(folderPath: string) {
    if (!tauriInvoke) {
      return;
    }
    try {
      await tauriInvoke('open_folder_in_file_manager', { path: folderPath });
    } catch (err) {
      setError(typeof err === 'string' ? err : t('无法打开目录', 'Failed to open folder'));
    }
  }

  async function handleOpenBrowserExtensionsPage(browserId: string) {
    if (!tauriInvoke) {
      return;
    }
    try {
      await tauriInvoke('open_browser_extensions_page', { browser: browserId });
    } catch (err) {
      setError(
        typeof err === 'string'
          ? err
          : t('无法自动打开扩展页，请复制地址在浏览器打开', 'Could not launch browser extensions page')
      );
    }
  }

  async function handleToggleBrowser(browserId: string, enabled: boolean, extId?: string) {
    if (!tauriInvoke) {
      setBrowsers((prev) => prev.map((b) => (b.id === browserId ? { ...b, enabled } : b)));
      notify(
        enabled
          ? t(`已启用 ${browserId} 集成`, `Enabled ${browserId} integration`)
          : t(`已停用 ${browserId} 集成`, `Disabled ${browserId} integration`)
      );
      return;
    }
    try {
      const updated = await tauriInvoke<BrowserIntegrationStatus[]>('set_browser_integration', {
        browser: browserId,
        enabled,
        extensionId: extId ?? null
      });
      setBrowsers(updated);
      notify(
        enabled
          ? t(`已启用 ${browserId}`, `Enabled ${browserId}`)
          : t(`已停用 ${browserId}`, `Disabled ${browserId}`)
      );
    } catch (err) {
      setError(typeof err === 'string' ? err : t('配置浏览器集成失败', 'Failed to configure browser integration'));
    }
  }

  async function handleInstallCli() {
    if (!tauriInvoke) {
      notify(
        t(
          '桌面安装包内支持一键安装 wirepass CLI',
          'One-click wirepass CLI install is available in the desktop app'
        )
      );
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('install_cli_to_path');
      setCliStatus(updated);
      notify(t(`已安装 CLI 到 ${updated.cli_path}`, `Installed CLI to ${updated.cli_path}`));
    } catch (err) {
      setError(typeof err === 'string' ? err : t('安装 CLI 失败', 'Failed to install CLI'));
    }
  }

  async function handleUninstallCli() {
    if (!tauriInvoke) {
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('uninstall_cli');
      setCliStatus(updated);
      notify(t('已卸载 wirepass CLI 符号链接', 'Uninstalled wirepass CLI symlink'));
    } catch (err) {
      setError(typeof err === 'string' ? err : t('卸载 CLI 失败', 'Failed to uninstall CLI'));
    }
  }

  async function handleInstallSkill() {
    if (!tauriInvoke) {
      notify(
        t(
          '桌面安装包内支持一键安装 AI Skill',
          'One-click AI Skill install is available in the desktop app'
        )
      );
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('install_ai_skill');
      setCliStatus(updated);
      notify(
        t(
          `已安装技能至 ${updated.skill_paths.length} 个目录`,
          `Installed skill to ${updated.skill_paths.length} directories`
        )
      );
    } catch (err) {
      setError(typeof err === 'string' ? err : t('安装 AI Skill 失败', 'Failed to install AI Skill'));
    }
  }

  async function handleWizardOpenKdbx(targetDbPath: string, targetKeyfile: string) {
    if (!tauriInvoke) {
      setDbPath(targetDbPath);
      setKeyfilePath(targetKeyfile || null);
      setCanDismissWizard(true);
      return;
    }
    const res = await tauriInvoke<BootstrapResponse>('open_and_start_kdbx', {
      dbPath: targetDbPath,
      keyfilePath: targetKeyfile || null
    });
    setDaemonUrl(res.daemon_url);
    setToken(res.token);
    setDbPath(res.db_path);
    setKeyfilePath(res.keyfile_path);
    setUnlockKeyfile(res.keyfile_path ?? '');
    setSshAgentSocket(res.ssh_agent_socket);
    setSettings({ ...DEFAULT_SETTINGS, ...res.settings });
    onSyncLocale(res.settings.language, res.system_locale ?? undefined);
    setCanDismissWizard(true);
    if (res.permission_error) {
      setError(res.permission_error);
    }
    void refreshIntegrations();
  }

  async function handleWizardCreateKdbx(
    targetDbPath: string,
    targetKeyfile: string,
    masterPassword: string,
    dbName: string
  ) {
    if (!tauriInvoke) {
      setDbPath(targetDbPath);
      setKeyfilePath(targetKeyfile || null);
      setCanDismissWizard(true);
      return;
    }
    const res = await tauriInvoke<BootstrapResponse>('create_and_start_kdbx', {
      dbPath: targetDbPath,
      keyfilePath: targetKeyfile || null,
      masterPassword,
      dbName
    });
    setDaemonUrl(res.daemon_url);
    setToken(res.token);
    setDbPath(res.db_path);
    setKeyfilePath(res.keyfile_path);
    setUnlockKeyfile(res.keyfile_path ?? '');
    setSshAgentSocket(res.ssh_agent_socket);
    setSettings({ ...DEFAULT_SETTINGS, ...res.settings });
    onSyncLocale(res.settings.language, res.system_locale ?? undefined);
    setCanDismissWizard(true);
    if (res.permission_error) {
      setError(res.permission_error);
    }
    void refreshIntegrations();
  }

  const generatorDefaultOptions = useMemo(
    () => ({
      length: settings.gen_password_length,
      symbols: settings.gen_include_symbols,
      words: settings.gen_passphrase_words,
      separator: settings.gen_passphrase_separator
    }),
    [
      settings.gen_password_length,
      settings.gen_include_symbols,
      settings.gen_passphrase_words,
      settings.gen_passphrase_separator
    ]
  );

  const handleClosePasswordGenerator = useCallback(() => {
    setPwGenState({ open: false });
  }, []);

  const handleReauthorizeVault = useCallback(async () => {
    if (!tauriInvoke) {
      return;
    }
    try {
      const res = await tauriInvoke<BootstrapResponse | null>('reauthorize_vault_access', {
        currentDbPath: dbPath || null
      });
      if (!res) {
        return;
      }
      setDaemonUrl(res.daemon_url);
      setToken(res.token);
      setDbPath(res.db_path);
      setKeyfilePath(res.keyfile_path);
      setUnlockKeyfile(res.keyfile_path ?? '');
      setSshAgentSocket(res.ssh_agent_socket);
      setSettings({ ...DEFAULT_SETTINGS, ...res.settings });
      onSyncLocale(res.settings.language, res.system_locale ?? undefined);
      setCanDismissWizard(true);
      setShowWizard(false);
      setError(null);
      notify(tRef.current('已恢复数据库访问权限，请解锁', 'Vault access restored. Ready to unlock.'));
    } catch (err) {
      setError(
        typeof err === 'string'
          ? err
          : tRef.current('重新授权失败，请重试', 'Failed to authorize vault access')
      );
    }
  }, [tauriInvoke, dbPath, onSyncLocale, notify]);

  const handleOpenPrivacySettings = useCallback(async () => {
    if (!tauriInvoke) {
      return;
    }
    await tauriInvoke('open_macos_privacy_settings').catch(() => null);
  }, [tauriInvoke]);

  if (booting) {
    return (
      <div className="wizard-screen">
        <div className="unlock-box">
          <div className="unlock-icon">
            <ShieldIcon size={24} />
          </div>
          <h2>{t('正在启动 WirePass…', 'Starting WirePass…')}</h2>
        </div>
      </div>
    );
  }

  const passwordGeneratorModal = (
    <PasswordGeneratorModal
      open={pwGenState.open}
      initialMode={pwGenState.initialMode}
      defaultOptions={generatorDefaultOptions}
      onClose={handleClosePasswordGenerator}
      onCopy={async (val) => {
        await handleCopy(val, t('已复制生成的密码', 'Generated password copied'), Boolean(token));
      }}
      onApply={pwGenState.onApply}
    />
  );

  if (showWizard) {
    return (
      <>
        <SetupWizard
          canDismiss={canDismissWizard}
          initialDbPath={dbPath || defaultDbPath}
          suggestedKdbxFiles={suggestedKdbxFiles}
          isTauri={isTauri}
          bioDevices={bioDevices}
          browsers={browsers}
          cliStatus={cliStatus}
          onPickKdbx={async () =>
            tauriInvoke ? tauriInvoke<string | null>('pick_kdbx_file') : null
          }
          onScanCloudKdbx={async () =>
            tauriInvoke ? tauriInvoke<string[]>('discover_cloud_kdbx_files') : []
          }
          onSaveKdbx={async () =>
            tauriInvoke ? tauriInvoke<string | null>('save_kdbx_file') : null
          }
          onPickKeyfile={async () =>
            tauriInvoke ? tauriInvoke<string | null>('pick_keyfile') : null
          }
          onGenerateKeyfile={async () =>
            tauriInvoke
              ? tauriInvoke<string>('generate_local_keyfile', { targetPath: null })
              : null
          }
          onOpenKdbx={handleWizardOpenKdbx}
          onCreateKdbx={handleWizardCreateKdbx}
          onToggleBrowser={(id, enabled) => handleToggleBrowser(id, enabled)}
          onInstallCli={handleInstallCli}
          onInstallSkill={handleInstallSkill}
          onOpenPasswordGenerator={(onApply) =>
            openPasswordGenerator({ mode: 'password', onApply })
          }
          onFinish={() => {
            setShowWizard(false);
            void refresh();
          }}
        />
        {passwordGeneratorModal}
      </>
    );
  }

  const parentGroupUuid =
    currentAncestors.length >= 2 ? currentAncestors[currentAncestors.length - 2] : null;
  const clipRemainMs = clipboardTimer ? Math.max(0, clipboardTimer.expiresAt - nowMs) : 0;
  const clipRemainSecs = Math.ceil(clipRemainMs / 1000);
  const clipPct = clipboardTimer
    ? Math.max(0, Math.min(100, (clipRemainMs / clipboardTimer.totalMs) * 100))
    : 0;

  function renderGroupTree(nodes: GroupNodeDto[], depth: number): ReactNode[] {
    const items: ReactNode[] = [];
    for (const node of nodes) {
      if (node.is_recycle_bin) {
        continue;
      }
      const children = node.children.filter((c) => !c.is_recycle_bin);
      const hasChildren = children.length > 0;
      const expanded = expandedGroups.has(node.uuid);
      items.push(
        <div key={node.uuid} className="tree-row" style={{ paddingLeft: `${depth * 12}px` }}>
          {hasChildren ? (
            <button
              type="button"
              className="tree-toggle"
              aria-label={expanded ? t(`折叠 ${node.name}`, `Collapse ${node.name}`) : t(`展开 ${node.name}`, `Expand ${node.name}`)}
              onClick={() => toggleGroupExpanded(node.uuid)}
            >
              {expanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />}
            </button>
          ) : (
            <span className="tree-spacer" />
          )}
          <button
            type="button"
            data-sidebar-group-uuid={node.uuid}
            aria-expanded={hasChildren ? expanded : undefined}
            className={`nav-item group-item ${nav === `group:${node.uuid}` ? 'active' : ''}`}
            style={{ flex: 1, minWidth: 0, paddingLeft: '6px' }}
            onClick={() => handleSidebarFolderClick(node.uuid, hasChildren)}
          >
            <FolderIcon size={14} />
            <span className="nav-label">{node.name}</span>
            <span className="nav-count">{node.entry_count + children.length}</span>
          </button>
        </div>
      );
      if (hasChildren && expanded) {
        items.push(...renderGroupTree(children, depth + 1));
      }
    }
    return items;
  }

  return (
    <div className="app-frame">
    <div className="app-shell">
      <aside className="sidebar" aria-label={t('主导航', 'Main navigation')}>
        <div className="sidebar-brand">
          <span className="brand-badge">
            <ShieldIcon size={18} />
          </span>
          <div className="brand-copy">
            <span className="brand-name">WirePass</span>
            <span className={`state-line ${status && !status.locked ? 'ok' : ''}`}>
              <span className="state-dot" />
              {status
                ? status.locked
                  ? t('已锁定', 'Locked')
                  : status.read_only
                    ? t('已解锁 · 只读', 'Unlocked · Read-only')
                    : t('已解锁', 'Unlocked')
                : t('未连接', 'Disconnected')}
            </span>
          </div>
        </div>

        <nav className="nav-groups">
          <div className="nav-group">
            <button
              type="button"
              className={`nav-item ${nav === 'all' ? 'active' : ''}`}
              onClick={() => {
                setNav('all');
                setEditorMode('view');
              }}
            >
              <LayersIcon size={15} />
              <span className="nav-label">{t('所有条目', 'All Items')}</span>
              <span className="nav-count">{counts.active}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'ai' ? 'active' : ''}`}
              onClick={() => {
                setNav('ai');
                setEditorMode('view');
              }}
            >
              <BotIcon size={15} className="tint-agent" />
              <span className="nav-label">{t('AI 授权', 'AI Access')}</span>
              <span className="nav-count">{counts.ai}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'trash' ? 'active' : ''}`}
              onClick={() => {
                setNav('trash');
                setEditorMode('view');
              }}
            >
              <TrashIcon size={15} />
              <span className="nav-label">{t('回收站', 'Trash')}</span>
              <span className="nav-count">{counts.trash}</span>
            </button>
          </div>

          {status && !status.locked && groupRoot && (
            <>
              <div className="nav-divider" />
              <div className="nav-group">
                <div className="group-header">
                  <button
                    type="button"
                    className="link-btn"
                    style={{ textDecoration: 'none', fontWeight: 600, fontSize: '11px' }}
                    onClick={() => openFolder(groupRoot.uuid)}
                  >
                    {t('分组', 'Groups')}
                  </button>
                  {!isReadOnly && (
                    <button
                      type="button"
                      className="group-add-btn"
                      aria-label={t('新建分组', 'New group')}
                      onClick={() => setAddingGroup((v) => !v)}
                    >
                      <PlusIcon size={13} />
                    </button>
                  )}
                </div>
                {addingGroup && !isReadOnly && (
                  <div className="inline-group-add">
                    <input
                      className="input"
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      disabled={savingEntry}
                      placeholder={t('分组名称', 'Group name')}
                      value={newGroupName}
                      onChange={(e) => setNewGroupName(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          void handleCreateGroup();
                        } else if (e.key === 'Escape') {
                          setAddingGroup(false);
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn primary compact-btn"
                      disabled={savingEntry}
                      onClick={() => void handleCreateGroup()}
                    >
                      <CheckIcon size={12} />
                    </button>
                  </div>
                )}
                {renderGroupTree(groupRoot.children, 0)}
              </div>
            </>
          )}

          <div className="nav-divider" />
          <div className="nav-group">
            <button
              type="button"
              className={`nav-item ${nav === 'generator' ? 'active' : ''}`}
              data-open-password-generator="sidebar"
              onClick={() => setNav('generator')}
            >
              <WandIcon size={15} />
              <span className="nav-label">{t('密码生成器', 'Generator')}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'approvals' ? 'active' : ''}`}
              onClick={() => setNav('approvals')}
            >
              <ShieldIcon size={15} />
              <span className="nav-label">{t('授权审批', 'Approvals')}</span>
              <span className="nav-count">
                {pendingApprovals.length > 0 ? pendingApprovals.length : leases.length}
              </span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'biometrics' ? 'active' : ''}`}
              onClick={() => setNav('biometrics')}
            >
              <FingerprintIcon size={15} />
              <span className="nav-label">{t('生物识别', 'Biometrics')}</span>
              <span className="nav-count">{bioDevices.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'audit' ? 'active' : ''}`}
              onClick={() => setNav('audit')}
            >
              <ListIcon size={15} />
              <span className="nav-label">{t('审计日志', 'Audit Log')}</span>
              <span className="nav-count">{auditEvents.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'settings' ? 'active' : ''}`}
              onClick={() => setNav('settings')}
            >
              <SettingsIcon size={15} />
              <span className="nav-label">{t('设置', 'Settings')}</span>
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          {status && !status.locked ? (
            <div className="lock-split" ref={lockMenuRef}>
              {lockMenuOpen && (
                <div className="lock-menu" role="menu" aria-label={t('锁定选项', 'Lock options')}>
                  <button
                    type="button"
                    role="menuitem"
                    className="lock-menu-item danger"
                    onClick={() => {
                      setLockMenuOpen(false);
                      void handleLock(false);
                    }}
                  >
                    <span>{t('锁定全部', 'Lock All')}</span>
                    <span className="lock-menu-tag">{t('清空 SSH', 'Clear SSH')}</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="lock-menu-item"
                    onClick={() => {
                      setLockMenuOpen(false);
                      void handleLock(true);
                    }}
                  >
                    <span>{t('仅锁数据库', 'Lock Vault Only')}</span>
                    <span className="lock-menu-tag">{t('保留 SSH', 'Keep SSH')}</span>
                  </button>
                  {status.ssh_loaded_keys > 0 && (
                    <>
                      <div className="lock-menu-divider" />
                      <button
                        type="button"
                        role="menuitem"
                        className="lock-menu-item"
                        onClick={() => {
                          setLockMenuOpen(false);
                          void handleClearSshKeys();
                        }}
                      >
                        <span>{t('仅清理 SSH', 'Clear SSH Keys')}</span>
                        <span className="lock-menu-tag mono">{status.ssh_loaded_keys}</span>
                      </button>
                    </>
                  )}
                </div>
              )}
              <button
                type="button"
                className="foot-btn danger split-main"
                onClick={() => {
                  setLockMenuOpen(false);
                  void handleLock();
                }}
              >
                <LockIcon size={13} />
                <span>
                  {settings.ssh_agent_clear_on_lock
                    ? t('锁定全部', 'Lock All')
                    : t('仅锁数据库', 'Lock Vault Only')}
                </span>
              </button>
              <button
                type="button"
                className="foot-btn danger split-caret"
                aria-label={t('选择锁定范围', 'Choose lock scope')}
                aria-haspopup="menu"
                aria-expanded={lockMenuOpen}
                onClick={() => setLockMenuOpen((v) => !v)}
              >
                <ChevronDownIcon size={12} />
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="foot-btn"
              onClick={() => {
                setCanDismissWizard(Boolean(token));
                setShowWizard(true);
              }}
            >
              <CompassIcon size={13} />
              <span>{t('切换库', 'Switch Vault')}</span>
            </button>
          )}
          <button
            type="button"
            className="foot-btn icon-only"
            aria-label={t('应用设置', 'Application settings')}
            onClick={() => setNav('settings')}
          >
            <SettingsIcon size={14} />
          </button>
        </div>
      </aside>

      <main className="main-stage">
        {error && (
          <div className="banner" role="alert">
            <span className="banner-text">
              {isFilePermissionError(error)
                ? t(
                    '系统拒绝访问数据库文件，请重新授权文件夹或文件权限',
                    'System denied access to the vault file. Re-authorize folder or file access.'
                  )
                : error}
            </span>
            <div className="banner-actions">
              {isFilePermissionError(error) && isTauri && (
                <>
                  <button
                    type="button"
                    className="btn primary compact-btn"
                    data-reauthorize-vault="true"
                    onClick={() => void handleReauthorizeVault()}
                  >
                    {t('授权访问', 'Grant Access')}
                  </button>
                  {isMacPlatform() && (
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      onClick={() => void handleOpenPrivacySettings()}
                    >
                      {t('系统隐私设置', 'Privacy Settings')}
                    </button>
                  )}
                </>
              )}
              <button
                type="button"
                className="banner-close"
                aria-label={t('关闭错误提示', 'Dismiss error')}
                onClick={() => setError(null)}
              >
                ×
              </button>
            </div>
          </div>
        )}

        {nav === 'settings' && (
          <SettingsPage
            settings={settings}
            isTauri={isTauri}
            dbPath={dbPath}
            keyfilePath={keyfilePath}
            sshAgentSocket={sshAgentSocket}
            sshLoadedKeys={status?.ssh_loaded_keys ?? 0}
            shortcutConflict={shortcutConflict}
            daemonUrl={daemonUrl}
            token={token}
            circuitTripped={status?.circuit_tripped ?? false}
            quickUnlockCount={status?.quick_unlock_slots.length ?? 0}
            browsers={browsers}
            cliStatus={cliStatus}
            syncStatus={syncStatus}
            backupStatus={backupStatus}
            updateInfo={updateInfo}
            checkingUpdate={checkingUpdate}
            installingUpdate={installingUpdate}
            updateProgress={updateProgress}
            onSaveBackupConfig={async (targets: BackupTargetConfig[], intervalMins: number) => {
              const updated = await client.saveBackupConfig(targets, intervalMins);
              setBackupStatus(updated);
              if (tauriInvoke) {
                await tauriInvoke('save_backup_config_pref', {
                  targets,
                  intervalMins
                }).catch(() => null);
              }
              notify(t('多云备份设置已保存', 'Multi-cloud backup settings saved'));
            }}
            onRunBackup={async () => {
              const report = await client.runBackup();
              await refresh();
              if (report.copied > 0) {
                notify(t(`已备份至 ${report.copied} 个目录`, `Backed up to ${report.copied} folders`));
              } else if (report.failed > 0) {
                notify(
                  t(
                    `备份异常：${report.failed} 个目录失败`,
                    `Backup issue: ${report.failed} folders failed`
                  )
                );
              } else {
                notify(t('备份已是最新，无变更', 'Backups are already up to date'));
              }
              return report;
            }}
            onPickBackupFolder={async () =>
              tauriInvoke ? tauriInvoke<string | null>('pick_backup_folder') : null
            }
            onScanCloudFolders={async () => client.discoverCloudFolders()}
            onCheckUpdate={() => handleCheckUpdate(false)}
            onInstallUpdate={handleInstallUpdate}
            onCancelUpdate={handleCancelUpdate}
            onOpenReleasePage={handleOpenReleasePage}
            onSaveSettings={handleSaveSettings}
            onResetCircuit={async () => {
              await client.updateConfig({ reset_circuit: true });
              await refresh();
              notify(t('已解除浏览器熔断状态', 'Browser circuit breaker reset'));
            }}
            onClearQuickUnlock={async () => {
              await client.clearQuickUnlock();
              await refresh();
              notify(t('已清除快速解锁缓存', 'Quick unlock cache cleared'));
            }}
            onClearSshKeys={handleClearSshKeys}
            onSaveSync={async (target: SyncTarget) => {
              const updated = await client.saveSyncConfig(target);
              setSyncStatus(updated);
              if (tauriInvoke) {
                await tauriInvoke('save_sync_target_pref', { target }).catch(() => null);
              }
              notify(t('同步配置已保存', 'Sync settings saved'));
            }}
            onTestSync={(target: SyncTarget) => client.testSyncConnection(target)}
            onRunSync={async () => {
              const res = await client.runSync();
              await refresh();
              return res;
            }}
            onMountShare={async (url: string) => {
              if (tauriInvoke) {
                await tauriInvoke('mount_network_share', { url });
                await refresh();
              }
            }}
            onToggleBrowser={handleToggleBrowser}
            onInstallBrowserExtension={handleInstallBrowserExtension}
            onOpenFolder={handleOpenFolder}
            onOpenBrowserExtensionsPage={handleOpenBrowserExtensionsPage}
            onInstallCli={handleInstallCli}
            onUninstallCli={handleUninstallCli}
            onInstallSkill={handleInstallSkill}
            onPreviewPassword={async (mode, s) => {
              if (!token) {
                return '';
              }
              const res = await client.generatePassword(mode, {
                length: s.gen_password_length,
                symbols: s.gen_include_symbols,
                words: s.gen_passphrase_words,
                separator: s.gen_passphrase_separator
              });
              return res.value;
            }}
            onSaveConnection={(url, tok) => {
              setDaemonUrl(url);
              setToken(tok);
              notify(t('已更新本地服务连接', 'Local service connection updated'));
            }}
            onOpenWizard={() => {
              setCanDismissWizard(true);
              setShowWizard(true);
            }}
            onOpenPasswordGenerator={() => setNav('generator')}
            onCopyText={(text, label) => handleCopy(text, label, false)}
          />
        )}

        {nav === 'generator' && (
          <section className="page-single" aria-label={t('密码生成器', 'Password Generator')}>
            <div className="panel pwgen-page-panel" data-password-generator-page="true">
              <PasswordGeneratorView
                active
                variant="page"
                defaultOptions={generatorDefaultOptions}
                onCopy={async (val) => {
                  await handleCopy(val, t('已复制生成的密码', 'Generated password copied'), Boolean(token));
                }}
              />
            </div>
          </section>
        )}

        {nav === 'approvals' && (
          <AuthorizationCenter
            client={client}
            daemonUrl={daemonUrl}
            locale={locale}
            pending={pendingApprovals}
            leases={leases}
            history={approvalHistory}
            lanStatus={lanApproverStatus}
            onLanStatusChange={setLanApproverStatus}
            onRefresh={refresh}
            onCopy={handleCopy}
            onNotify={notify}
          />
        )}

        {nav === 'biometrics' && (
          <section
            className="page-single"
            aria-label={t('生物识别与指纹设备', 'Biometric and fingerprint devices')}
          >
            <div className="page-stack">
              <div className="panel">
                <div className="section-head">
                  <div className="title-with-icon">
                    <FingerprintIcon size={16} />
                    <h2>{t('生物识别设备', 'Biometric Devices')}</h2>
                  </div>
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() => void refresh()}
                  >
                    <RefreshIcon size={13} />
                    <span>{t('刷新', 'Refresh')}</span>
                  </button>
                </div>
                <div className="card-list">
                  {bioDevices.length === 0 ? (
                    <div className="empty-box">
                      {t('未检测到内置或外部指纹设备', 'No built-in or external biometric devices detected')}
                    </div>
                  ) : (
                    bioDevices.map((d) => (
                      <div key={d.id} className="device-card">
                        <div className="entry-text">
                          <span className="entry-title">{d.name}</span>
                          <span className="entry-sub mono">{d.path}</span>
                        </div>
                        <span className="badge ok">
                          {d.supports_hmac_secret
                            ? 'HMAC-Secret'
                            : d.driver === 'biokey_hid'
                              ? t('HID 智能', 'HID Smart')
                              : d.driver === 'biokey_cdc'
                                ? 'USB CDC'
                                : t('已就绪', 'Ready')}
                        </span>
                      </div>
                    ))
                  )}
                </div>

                {status && status.quick_unlock_slots.length > 0 && (
                  <>
                    <div className="section-head">
                      <h3>{t('快速解锁会话', 'Quick Unlock Sessions')}</h3>
                      <button
                        type="button"
                        className="btn danger-ghost compact-btn"
                        onClick={() =>
                          void client
                            .clearQuickUnlock()
                            .then(() => refresh())
                            .then(() => notify(t('已清除快速解锁缓存', 'Quick unlock cache cleared')))
                        }
                      >
                        {t('清除全部', 'Clear All')}
                      </button>
                    </div>
                    <div className="card-list">
                      {status.quick_unlock_slots.map((slot) => (
                        <div key={slot.slot_id} className="device-card">
                          <div className="entry-text">
                            <span className="entry-title">{slot.label}</span>
                            <span className="entry-sub mono">{slot.provider}</span>
                          </div>
                          <span className="badge ok">
                            {slot.hardware_bound
                              ? t('硬件绑定', 'Hardware-bound')
                              : t('系统生物识别', 'System Biometrics')}
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>

              <div className="panel">
                <div className="section-head">
                  <div className="title-with-icon">
                    <FingerprintIcon size={16} />
                    <h2>{t('BioKey 指纹', 'BioKey Fingerprint')}</h2>
                    {detectedBioKeyHid && (
                      <span className="badge ok">
                        {bioKeyHidEndpoints[0]?.firmware_version
                          ? `HID v${bioKeyHidEndpoints[0].firmware_version}`
                          : t('HID 智能', 'HID Smart')}
                      </span>
                    )}
                    {bioKeyInfo && (
                      <span className={`badge ${bioKeyInfo.sensor_ok ? 'ok' : 'danger'}`}>
                        {bioKeyInfo.template_count}/{bioKeyInfo.capacity}
                      </span>
                    )}
                  </div>
                  <div className="chip-row">
                    {detectedBioKeyHid && (
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        disabled={bioKeyBusy}
                        onClick={() => void handleTestBioKeyHid()}
                      >
                        {t('测试 HID', 'Test HID')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      disabled={bioKeyBusy}
                      onClick={() => void handleProbeBioKey()}
                    >
                      {t('检测', 'Probe')}
                    </button>
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      disabled={bioKeyBusy}
                      onClick={() => void handleTestBioKeyLed()}
                    >
                      {t('测试灯环', 'Test LED')}
                    </button>
                  </div>
                </div>

                <div className="form-grid">
                  <div className="setting-block">
                    <span className="field-label">{t('解锁模式', 'Unlock Mode')}</span>
                    <div className="choice-row">
                      {(
                        [
                          { id: 'auto', zh: '自动', en: 'Auto' },
                          { id: 'hid', zh: 'HID 智能', en: 'HID Smart' },
                          { id: 'cdc', zh: 'CDC 串口', en: 'USB CDC' }
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.id}
                          type="button"
                          className={`seg-btn ${bioKeyMode === opt.id ? 'active choice' : ''}`}
                          onClick={() => setBioKeyMode(opt.id)}
                        >
                          {t(opt.zh, opt.en)}
                        </button>
                      ))}
                    </div>
                  </div>
                  {bioDevices.filter((d) => d.driver === 'biokey_cdc').length > 1 && (
                    <div className="chip-row">
                      {bioDevices
                        .filter((d) => d.driver === 'biokey_cdc')
                        .map((d) => (
                          <button
                            key={d.id}
                            type="button"
                            className={`btn compact-btn ${bioKeyPort === d.path ? 'primary' : 'ghost'}`}
                            onClick={() => setBioKeyPort(d.path)}
                          >
                            <span className="mono">{d.path}</span>
                          </button>
                        ))}
                    </div>
                  )}

                  <div className="input-row">
                    <div className="field-group" style={{ flex: 1 }}>
                      <label className="field-label" htmlFor="biokey-port-input">
                        {t('串口路径', 'Serial Port')}
                      </label>
                      <input
                        id="biokey-port-input"
                        className="input mono"
                        type="text"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        placeholder="/dev/cu.usbmodem1101 / COM5"
                        value={bioKeyPort}
                        onChange={(e) => setBioKeyPort(e.target.value)}
                      />
                    </div>

                    <div className="field-group" style={{ width: '98px' }}>
                      <label className="field-label" htmlFor="biokey-baud-select">
                        {t('波特率', 'Baud')}
                      </label>
                      <select
                        id="biokey-baud-select"
                        className="input mono"
                        value={bioKeyBaud}
                        onChange={(e) => setBioKeyBaud(Number(e.target.value))}
                      >
                        <option value={57600}>57600</option>
                        <option value={115200}>115200</option>
                        <option value={9600}>9600</option>
                      </select>
                    </div>
                  </div>

                  <div className="panel-inset">
                    <div className="section-head">
                      <h3>{t('设备内指纹', 'On-Device Fingerprints')}</h3>
                      {bioKeyInfo && (
                        <span className={`badge ${bioKeyInfo.sensor_ok ? 'ok' : 'danger'}`}>
                          {bioKeyInfo.sensor_ok
                            ? t('传感器正常', 'Sensor OK')
                            : t('传感器异常', 'Sensor Error')}
                        </span>
                      )}
                    </div>

                    {bioKeyInfo && bioKeyInfo.slots.length > 0 && (
                      <div className="chip-row">
                        {bioKeyInfo.slots.map((slot) => (
                          <button
                            key={slot}
                            type="button"
                            className={`btn compact-btn ${bioKeySlotInput === String(slot) ? 'primary' : 'ghost'}`}
                            onClick={() =>
                              setBioKeySlotInput((prev) =>
                                prev === String(slot) ? '' : String(slot)
                              )
                            }
                          >
                            <span className="mono">#{slot}</span>
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="input-row">
                      <input
                        id="biokey-slot-input"
                        aria-label={t('指纹槽位', 'Finger Slot')}
                        className="input mono"
                        style={{ width: '88px' }}
                        type="number"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        min={0}
                        max={bioKeyInfo ? Math.max(0, bioKeyInfo.capacity - 1) : 199}
                        placeholder={t('自动', 'Auto')}
                        value={bioKeySlotInput}
                        onChange={(e) => setBioKeySlotInput(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        disabled={bioKeyBusy}
                        onClick={() => void handleEnrollBioKeyFinger()}
                      >
                        {t('录入指纹', 'Enroll Finger')}
                      </button>
                      <button
                        type="button"
                        className="btn danger-ghost compact-btn"
                        disabled={bioKeyBusy || bioKeySlotInput.trim() === ''}
                        onClick={() => void handleDeleteBioKeyFinger()}
                      >
                        {t('删除槽位', 'Delete Slot')}
                      </button>
                    </div>
                  </div>

                  <button
                    type="button"
                    className="btn primary full"
                    title={
                      !status || status.locked
                        ? t('请先用主密码解锁数据库', 'Unlock vault with master password first')
                        : undefined
                    }
                    disabled={
                      bioKeyBusy ||
                      !status ||
                      status.locked ||
                      (!bioKeyPort.trim() && !detectedBioKeyHid) ||
                      (bioKeyInfo !== null && bioKeyInfo.template_count === 0)
                    }
                    onClick={() => void handleBindBioKey()}
                  >
                    <FingerprintIcon size={15} />
                    <span>{t('绑定快速解锁', 'Bind Quick Unlock')}</span>
                  </button>

                  {bioKeyMsg && <div className="empty-box">{bioKeyMsg}</div>}
                </div>
              </div>
            </div>
          </section>
        )}

        {nav === 'audit' && (
          <section className="page-single" aria-label={t('审计日志', 'Audit log')}>
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <ListIcon size={16} />
                  <h2>{t('审计日志', 'Audit Log')}</h2>
                </div>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void refresh()}
                >
                  <RefreshIcon size={13} />
                  <span>{t('刷新', 'Refresh')}</span>
                </button>
              </div>
              <div className="card-list">
                {auditEvents.length === 0 ? (
                  <div className="empty-box">{t('暂无审计日志', 'No audit events yet')}</div>
                ) : (
                  [...auditEvents].reverse().map((ev) => (
                    <div key={ev.seq} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">
                          #{ev.seq} · {getActionLabel(ev.action, t)}
                        </span>
                        <span className="entry-sub mono">
                          {formatDateTime(ev.timestamp, locale)} · {ev.actor} · {ev.target}
                        </span>
                      </div>
                      <span
                        className={`badge ${ev.outcome === 'allow' || ev.outcome === 'ok' ? 'ok' : 'danger'}`}
                      >
                        {getOutcomeLabel(ev.outcome, t)}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}

        {isVaultView && (!status || status.locked) && (
          <section className="center-stage" aria-label={t('解锁数据库', 'Unlock vault')}>
            <div className="unlock-box">
              <div className="unlock-icon">
                <LockIcon size={24} />
              </div>
              <h2>{dbPath ? basenameOf(dbPath) : 'WirePass'}</h2>

              {status && status.quick_unlock_slots.length > 0 && (
                <div className="form-grid full">
                  {status.quick_unlock_slots.map((slot) => (
                    <button
                      key={slot.slot_id}
                      type="button"
                      className="btn primary full"
                      disabled={unlocking && slot.provider !== 'biokey'}
                      onClick={() => void handleQuickUnlock(slot)}
                    >
                      <FingerprintIcon size={16} />
                      <span>
                        {unlockingSlotId === slot.slot_id && slot.provider === 'biokey'
                          ? bioKeyHidLive?.mode === 'hid'
                            ? bioKeyHidLive.state === 'ready'
                              ? t('BioKey HID 就绪 · 请按指纹', 'BioKey HID Ready · Touch sensor')
                              : bioKeyHidLive.state === 'finger_down'
                                ? t('正在识别指纹…', 'Identifying fingerprint…')
                                : bioKeyHidLive.state === 'no_match'
                                  ? t('未匹配 · 请抬手重试', 'No match · Lift and retry')
                                  : bioKeyHidLive.state === 'poor_image'
                                    ? t('图像质量不足 · 请抬手重试', 'Poor image · Lift and retry')
                                    : bioKeyHidLive.state === 'finger_up'
                                      ? t('请再次按指', 'Touch sensor again')
                                      : t('正在启动 BioKey HID…', 'Starting BioKey HID…')
                            : t('等待 BioKey 指纹 · 点击取消', 'Listening on BioKey · Click to cancel')
                          : t(`指纹快速解锁 · ${slot.label}`, `Quick Unlock · ${slot.label}`)}
                      </span>
                    </button>
                  ))}
                </div>
              )}

              <div className="form-grid full">
                <div className="field-group">
                  <label className="field-label" htmlFor="unlock-pass">
                    {t('主密码', 'Master Password')}
                  </label>
                  <div className="input-row">
                    <input
                      id="unlock-pass"
                      className="input"
                      type={showMasterPass ? 'text' : 'password'}
                      autoFocus
                      spellCheck={false}
                      autoCorrect="off"
                      autoCapitalize="off"
                      placeholder={t('输入主密码', 'Enter master password')}
                      value={masterPass}
                      onChange={(e) => {
                        userTypedUnlockRef.current = true;
                        cancelUnlockFocusTimers();
                        setMasterPass(e.target.value);
                      }}
                      onKeyDown={(e) => {
                        userTypedUnlockRef.current = true;
                        cancelUnlockFocusTimers();
                        if (e.key === 'Enter') {
                          void handleUnlock();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn ghost icon-only"
                      aria-label={
                        showMasterPass
                          ? t('隐藏主密码', 'Hide master password')
                          : t('显示主密码', 'Show master password')
                      }
                      onClick={() => setShowMasterPass((v) => !v)}
                    >
                      {showMasterPass ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                    </button>
                  </div>
                </div>

                {(unlockKeyfile || isTauri) && (
                  <div className="field-group">
                    <label className="field-label" htmlFor="unlock-kf">
                      {t('密钥文件', 'Keyfile')}
                    </label>
                    <div className="input-row">
                      <input
                        id="unlock-kf"
                        className="input mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        placeholder={t('留空则不使用', 'Leave empty if not used')}
                        value={unlockKeyfile}
                        onChange={(e) => setUnlockKeyfile(e.target.value)}
                      />
                      {isTauri && (
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() =>
                            void tauriInvoke?.<string | null>('pick_keyfile').then((p) => {
                              if (p) setUnlockKeyfile(p);
                            })
                          }
                        >
                          {t('选择', 'Browse')}
                        </button>
                      )}
                    </div>
                  </div>
                )}

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={unlockReadOnly}
                    onChange={(e) => setUnlockReadOnly(e.target.checked)}
                  />
                  <span>{t('只读打开', 'Open read-only')}</span>
                </label>

                <button
                  type="button"
                  className={`btn ${status && status.quick_unlock_slots.length > 0 ? 'ghost' : 'primary'} full`}
                  disabled={unlocking || !token}
                  onClick={() => void handleUnlock()}
                >
                  <KeyIcon size={15} />
                  <span>{unlocking ? t('正在解锁…', 'Unlocking…') : t('解锁', 'Unlock')}</span>
                </button>
              </div>

              <div className="pill-row">
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => {
                    setCanDismissWizard(Boolean(token));
                    setShowWizard(true);
                  }}
                >
                  {t('切换或新建数据库', 'Switch or create vault')}
                </button>
                <span className="status-sep" />
                <button
                  type="button"
                  className="link-btn"
                  data-open-password-generator="unlock"
                  onClick={() => setNav('generator')}
                >
                  {t('密码生成器', 'Password Generator')}
                </button>
              </div>
            </div>
          </section>
        )}

        {isVaultView && status && !status.locked && (
          <section className="list-column" aria-label={t('密码条目列表', 'Entry list')}>
              <div className="list-toolbar">
                <div className="search-wrap">
                  <SearchIcon size={14} className="search-ico" />
                  <input
                    id="vault-search-input"
                    className="search-input"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    aria-label={t('搜索密码条目', 'Search entries')}
                    placeholder={t('搜索', 'Search')}
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && visibleEntries.length > 0) {
                        e.preventDefault();
                        const targetUuid =
                          selectedUuid && visibleEntries.some((item) => item.uuid === selectedUuid)
                            ? selectedUuid
                            : (visibleEntries[0]?.uuid ?? null);
                        if (targetUuid) {
                          setSelectedUuid(targetUuid);
                          setEditorMode('view');
                          window.requestAnimationFrame(() => {
                            const el = document.querySelector<HTMLButtonElement>(
                              `[data-entry-uuid="${targetUuid}"]`
                            );
                            el?.focus();
                          });
                        }
                      }
                    }}
                  />
                  {query.length > 0 && (
                    <button
                      type="button"
                      className="search-clear-btn"
                      data-search-clear="vault"
                      aria-label={t('清空搜索', 'Clear search')}
                      title={t('清空搜索', 'Clear search')}
                      onClick={() => {
                        setQuery('');
                        document.getElementById('vault-search-input')?.focus();
                      }}
                    >
                      <XIcon size={12} />
                    </button>
                  )}
                  <button
                    type="button"
                    className="kbd-chip"
                    onClick={() => {
                      setQuickPickQuery('');
                      setQuickPickOpen(true);
                    }}
                  >
                    {formatShortcutDisplay(settings.quick_pick_shortcut)}
                  </button>
                </div>
                {syncStatus?.enabled && !isReadOnly && (
                  <button
                    type="button"
                    className="btn ghost icon-only"
                    aria-label={t('立即同步', 'Sync now')}
                    title={t('立即同步', 'Sync now')}
                    onClick={() => void handleMergeExternal()}
                  >
                    <RefreshIcon size={14} />
                  </button>
                )}
                {!isReadOnly && (
                  <button
                    type="button"
                    className="btn primary icon-only"
                    aria-label={t('新建条目', 'New entry')}
                    title={t('新建条目', 'New entry')}
                    disabled={savingEntry}
                    onClick={openCreateForm}
                  >
                    <PlusIcon size={15} />
                  </button>
                )}
              </div>

              {!isSearching && currentGroup && parentGroupUuid && (
                <div className="folder-bar">
                  <button
                    type="button"
                    className="group-add-btn"
                    aria-label={t('返回上一级', 'Back to parent group')}
                    onClick={() => openFolder(parentGroupUuid)}
                  >
                    <ArrowLeftIcon size={14} />
                  </button>
                  <span className="folder-bar-title">{currentGroup.name}</span>
                </div>
              )}

              <div
                className="entry-scroll"
                onScroll={() => {
                  if (entryMenu) {
                    setEntryMenu(null);
                  }
                }}
              >
                {(isSearching
                  ? matchedFolders.length === 0 && visibleEntries.length === 0
                  : currentChildFolders.length === 0 && visibleEntries.length === 0) ? (
                  <div className="empty-list">
                    <KeyIcon size={24} className="muted-ico" />
                    <span>
                      {isSearching
                        ? t('没有匹配结果', 'No matching results')
                        : t('当前文件夹为空', 'This folder is empty')}
                    </span>
                    {nav !== 'trash' && !isReadOnly && !isSearching && (
                      <button
                        type="button"
                        className="btn primary compact-btn"
                        disabled={savingEntry}
                        onClick={openCreateForm}
                      >
                        <PlusIcon size={13} />
                        <span>{t('新建条目', 'New Entry')}</span>
                      </button>
                    )}
                  </div>
                ) : (
                  <>
                    {isSearching && matchedFolders.length > 0 && (
                      <>
                        <div className="list-section-head">
                          <span>{t('文件夹', 'Folders')}</span>
                          <span className="nav-count">{matchedFolders.length}</span>
                        </div>
                        {matchedFolders.map((folder) => (
                          <button
                            key={folder.uuid}
                            type="button"
                            data-search-folder-uuid={folder.uuid}
                            className="entry-item"
                            onClick={() => {
                              setQuery('');
                              openFolder(folder.uuid);
                            }}
                          >
                            <span className="folder-avatar">
                              <FolderIcon size={15} />
                            </span>
                            <span className="entry-text">
                              <span className="entry-title">{folder.name}</span>
                              {folder.path !== folder.name && (
                                <span className="entry-sub">{folder.path}</span>
                              )}
                            </span>
                            <span className="dot-tag comp-folder">{t('文件夹', 'Folder')}</span>
                            <span className="nav-count">
                              {folder.entryCount + folder.folderCount}
                            </span>
                            <ChevronRightIcon size={13} className="muted-ico" />
                          </button>
                        ))}
                      </>
                    )}
                    {!isSearching &&
                      currentChildFolders.map((folder) => {
                        const subFolders = folder.children.filter((c) => !c.is_recycle_bin).length;
                        return (
                          <button
                            key={folder.uuid}
                            type="button"
                            className="entry-item"
                            onClick={() => openFolder(folder.uuid)}
                          >
                            <span className="folder-avatar">
                              <FolderIcon size={15} />
                            </span>
                            <span className="entry-text">
                              <span className="entry-title">{folder.name}</span>
                            </span>
                            <span className="nav-count">{folder.entry_count + subFolders}</span>
                            <ChevronRightIcon size={13} className="muted-ico" />
                          </button>
                        );
                      })}
                    {isSearching && visibleEntries.length > 0 && (
                      <div className="list-section-head">
                        <span>{t('条目', 'Items')}</span>
                        <span className="nav-count">{visibleEntries.length}</span>
                      </div>
                    )}
                    {visibleEntries.map((item) => {
                      const isAi = item.ai_policy.allow_run || item.ai_policy.allow_proxy;
                      const primaryUrl = getEntryUrls(item)[0] ?? '';
                      return (
                        <button
                          key={item.uuid}
                          type="button"
                          data-entry-uuid={item.uuid}
                          className={`entry-item ${selectedUuid === item.uuid && editorMode === 'view' ? 'selected' : ''}`}
                          onClick={() => {
                            setEntryMenu(null);
                            setSelectedUuid(item.uuid);
                            setEditorMode('view');
                            setEntryModalOpen(true);
                          }}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            setSelectedUuid(item.uuid);
                            setEditorMode('view');
                            const pos = clampContextMenuPosition(
                              e.clientX,
                              e.clientY,
                              214,
                              260,
                              window.innerWidth,
                              window.innerHeight
                            );
                            setEntryMenu({ item, left: pos.left, top: pos.top });
                          }}
                        >
                          <span className={`avatar ${isAi ? 'comp-agent' : 'comp-daily'}`}>
                            {(item.title[0] ?? 'K').toUpperCase()}
                          </span>
                          <span className="entry-text">
                            <span className="entry-title">{item.title}</span>
                            <span className="entry-sub">
                              {item.username || primaryUrl || formatGroupPath(item.group_path)}
                            </span>
                            {isSearching && item.group_path && (
                              <span className="entry-sub">{formatGroupPath(item.group_path)}</span>
                            )}
                            {item.match_snippet && (
                              <span className="entry-snippet">{item.match_snippet}</span>
                            )}
                          </span>
                          {item.username && primaryUrl && (
                            <span className="entry-url-col mono">{primaryUrl}</span>
                          )}
                          {item.attachment_count > 0 && (
                            <span
                              className="dot-tag comp-neutral"
                              aria-label={t(
                                `${item.attachment_count} 个附件`,
                                `${item.attachment_count} attachments`
                              )}
                            >
                              <PaperclipIcon size={10} />
                              <span>{item.attachment_count}</span>
                            </span>
                          )}
                          {item.has_totp && <span className="dot-tag comp-daily">2FA</span>}
                          {isAi && <span className="dot-tag comp-agent">AI</span>}
                          {item.has_ssh_key && (
                            <span className={`dot-tag ${item.ssh_loaded ? 'comp-daily' : 'comp-critical'}`}>
                              SSH
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </>
                )}
              </div>
            </section>
        )}

        {entryModalOpen && isVaultView && status && !status.locked && (
          <div
            className="modal-backdrop centered"
            role="dialog"
            aria-modal="true"
            aria-label={t('条目详情与编辑', 'Entry details and editor')}
            data-entry-detail-modal="true"
            onClick={() => {
              if (!savingEntryRef.current) {
                setEditorMode('view');
                setEntryModalOpen(false);
              }
            }}
          >
            <div className="modal-card entry-detail-modal" onClick={(e) => e.stopPropagation()}>
              {editorMode !== 'view' ? (
                <div className="detail-scroll">
                  <div className="detail-header">
                    <h2>{editorMode === 'edit' ? t('编辑条目', 'Edit Entry') : t('新建条目', 'New Entry')}</h2>
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost"
                        disabled={savingEntry}
                        onClick={() => {
                          if (editorMode === 'create') {
                            setEntryModalOpen(false);
                          }
                          setEditorMode('view');
                        }}
                      >
                        {t('取消', 'Cancel')}
                      </button>
                      <button
                        type="button"
                        className="btn primary"
                        disabled={savingEntry}
                        data-save-entry-btn="true"
                        onClick={() => void handleSaveEntry()}
                      >
                        <CheckIcon size={14} />
                        <span>{savingEntry ? t('保存中…', 'Saving…') : t('保存', 'Save')}</span>
                      </button>
                      <button
                        type="button"
                        className="btn ghost icon-only"
                        disabled={savingEntry}
                        aria-label={t('关闭', 'Close')}
                        onClick={() => {
                          setEditorMode('view');
                          setEntryModalOpen(false);
                        }}
                      >
                        <XIcon size={14} />
                      </button>
                    </div>
                  </div>

                  <fieldset disabled={savingEntry} className="editor-fieldset">
                    <div className="two-col">
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-title">
                          {t('标题', 'Title')}
                        </label>
                        <input
                          id="ed-title"
                          className="input"
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          placeholder={t('例如 GitHub / OpenAI', 'e.g. GitHub / OpenAI')}
                          value={form.title}
                          onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))}
                        />
                      </div>
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-group">
                          {t('分组', 'Group')}
                        </label>
                        <select
                          id="ed-group"
                          className="input"
                          value={form.groupUuid}
                          onChange={(e) => setForm((f) => ({ ...f, groupUuid: e.target.value }))}
                        >
                          {groupRoot && (
                            <option value={groupRoot.uuid}>{groupRoot.name}</option>
                          )}
                          {flatGroups.map((g) => (
                            <option key={g.uuid} value={g.uuid}>
                              {'\u00a0\u00a0'.repeat(g.depth)}
                              {g.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-user">
                        {t('账号', 'Username')}
                      </label>
                      <input
                        id="ed-user"
                        className="input"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={form.username}
                        onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-pass">
                        {t('密码', 'Password')}
                      </label>
                      <div className="input-row">
                        <input
                          id="ed-pass"
                          className="input mono"
                          type={showFormPassword ? 'text' : 'password'}
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          value={form.password}
                          onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                        />
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label={
                            showFormPassword
                              ? t('隐藏密码', 'Hide password')
                              : t('显示密码', 'Show password')
                          }
                          onClick={() => setShowFormPassword((v) => !v)}
                        >
                          {showFormPassword ? <EyeOffIcon size={14} /> : <EyeIcon size={14} />}
                        </button>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          data-open-password-generator="entry-password"
                          onClick={() =>
                            openPasswordGenerator({
                              mode: 'password',
                              onApply: (pw) => {
                                setForm((prev) => ({ ...prev, password: pw }));
                                setShowFormPassword(true);
                              }
                            })
                          }
                        >
                          <WandIcon size={13} />
                          <span>{t('随机密码', 'Generate')}</span>
                        </button>
                      </div>
                    </div>

                    <div className="field-group">
                      <div className="section-head">
                        <label className="field-label" htmlFor="ed-url">
                          {t('网址', 'URLs')}
                        </label>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          data-add-url-btn="true"
                          onClick={() =>
                            setForm((f) => ({ ...f, urls: [...f.urls, ''] }))
                          }
                        >
                          <PlusIcon size={12} />
                          <span>{t('添加网址', 'Add URL')}</span>
                        </button>
                      </div>
                      <div className="url-editor-list">
                        {form.urls.map((u, idx) => (
                          <div key={idx} className="input-row">
                            <input
                              id={idx === 0 ? 'ed-url' : `ed-url-${idx}`}
                              className="input mono"
                              spellCheck={false}
                              autoCorrect="off"
                              autoCapitalize="off"
                              placeholder={
                                idx === 0
                                  ? 'https://example.com'
                                  : `https://mirror-${idx}.example.com`
                              }
                              value={u}
                              onChange={(e) => {
                                const val = e.target.value;
                                setForm((f) => ({
                                  ...f,
                                  urls: f.urls.map((item, i) => (i === idx ? val : item))
                                }));
                              }}
                            />
                            {form.urls.length > 1 && (
                              <button
                                type="button"
                                className="btn ghost icon-only"
                                aria-label={t('移除此网址', 'Remove URL')}
                                onClick={() =>
                                  setForm((f) => {
                                    const next = f.urls.filter((_, i) => i !== idx);
                                    return { ...f, urls: next.length > 0 ? next : [''] };
                                  })
                                }
                              >
                                <XIcon size={13} />
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="two-col">
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-totp">
                          {t('动态验证码', 'Authenticator TOTP')}
                        </label>
                        <input
                          id="ed-totp"
                          className="input mono"
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          placeholder={t('密钥', 'Secret key')}
                          value={form.totpSecret}
                          onChange={(e) => setForm((f) => ({ ...f, totpSecret: e.target.value }))}
                        />
                      </div>
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-tags">
                          {t('标签', 'Tags')}
                        </label>
                        <input
                          id="ed-tags"
                          className="input"
                          spellCheck={false}
                          autoCorrect="off"
                          autoCapitalize="off"
                          placeholder={t('逗号分隔', 'Comma-separated')}
                          value={form.tagsText}
                          onChange={(e) => setForm((f) => ({ ...f, tagsText: e.target.value }))}
                        />
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-notes">
                        {t('备注', 'Notes')}
                      </label>
                      <textarea
                        id="ed-notes"
                        className="input area"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        value={form.notes}
                        onChange={(e) => setForm((f) => ({ ...f, notes: e.target.value }))}
                      />
                    </div>

                    <div className="panel">
                      <div className="title-with-icon">
                        <BotIcon size={15} />
                        <h3>{t('AI 授权', 'AI Access')}</h3>
                      </div>
                      <div className="setting-list">
                        <div className="setting-row">
                          <span className="setting-title">{t('允许 run 注入', 'Allow run injection')}</span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.allowRun}
                            aria-label={t('允许 wirepass run', 'Allow wirepass run')}
                            className={`toggle-switch ${form.allowRun ? 'on' : ''}`}
                            onClick={() => setForm((f) => ({ ...f, allowRun: !f.allowRun }))}
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                        <div className="setting-row">
                          <span className="setting-title">{t('允许 proxy 注入', 'Allow proxy injection')}</span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.allowProxy}
                            aria-label={t('允许 wirepass proxy', 'Allow wirepass proxy')}
                            className={`toggle-switch ${form.allowProxy ? 'on' : ''}`}
                            onClick={() => setForm((f) => ({ ...f, allowProxy: !f.allowProxy }))}
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                        <div className="setting-row">
                          <span className="setting-title">
                            {t('调用前验证生物识别', 'Require biometrics before access')}
                          </span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.requireBiometric}
                            aria-label={t('需要生物识别确认', 'Require biometric verification')}
                            className={`toggle-switch ${form.requireBiometric ? 'on' : ''}`}
                            onClick={() =>
                              setForm((f) => ({ ...f, requireBiometric: !f.requireBiometric }))
                            }
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                      </div>
                      {(form.allowProxy || form.allowRun) && (
                        <div className="two-col">
                          <div className="field-group">
                            <label className="field-label" htmlFor="ed-hosts">
                              {t('允许域名', 'Allowed Hosts')}
                            </label>
                            <input
                              id="ed-hosts"
                              className="input mono"
                              spellCheck={false}
                              autoCorrect="off"
                              autoCapitalize="off"
                              placeholder="api.openai.com, api.github.com"
                              value={form.allowedHostsText}
                              onChange={(e) =>
                                setForm((f) => ({ ...f, allowedHostsText: e.target.value }))
                              }
                            />
                          </div>
                          <div className="field-group">
                            <label className="field-label" htmlFor="ed-header">
                              {t('注入请求头', 'Inject Header')}
                            </label>
                            <input
                              id="ed-header"
                              className="input mono"
                              spellCheck={false}
                              autoCorrect="off"
                              autoCapitalize="off"
                              placeholder="Authorization: Bearer {{secret}}"
                              value={form.injectHeader}
                              onChange={(e) =>
                                setForm((f) => ({ ...f, injectHeader: e.target.value }))
                              }
                            />
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="field-group">
                      <div className="section-head">
                        <label className="field-label" htmlFor="ed-ssh">
                          {t('SSH 私钥', 'SSH Private Key')}
                        </label>
                        {isTauri && (
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            onClick={() =>
                              void tauriInvoke?.<string | null>('pick_ssh_key_file')
                                .then((pem) => {
                                  if (pem) {
                                    setForm((f) => ({ ...f, sshPrivateKey: pem }));
                                    notify(t('已导入 SSH 私钥', 'SSH private key imported'));
                                  }
                                })
                                .catch((err) => {
                                  setError(
                                    typeof err === 'string'
                                      ? err
                                      : t('读取私钥文件失败', 'Failed to read private key file')
                                  );
                                })
                            }
                          >
                            {t('导入文件', 'Import File')}
                          </button>
                        )}
                      </div>
                      <textarea
                        id="ed-ssh"
                        className="input area mono"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="off"
                        placeholder={
                          editorMode === 'edit' && detail?.ssh_private_key_present
                            ? t('留空保留现有 SSH 私钥', 'Leave empty to keep existing SSH private key')
                            : '-----BEGIN OPENSSH PRIVATE KEY-----'
                        }
                        value={form.sshPrivateKey}
                        onChange={(e) => setForm((f) => ({ ...f, sshPrivateKey: e.target.value }))}
                      />
                    </div>
                  </fieldset>
                </div>
              ) : !detail ? (
                <div className="empty-detail">
                  <ShieldIcon size={32} className="muted-ico" />
                  <span>
                    {isReadOnly
                      ? t('选择左侧条目', 'Select an entry on the left')
                      : t('选择左侧条目，或新建一条', 'Select an entry or create a new one')}
                  </span>
                </div>
              ) : (
                <div className="detail-scroll">
                  <div className="detail-header">
                    <div className="detail-title-group">
                      <span
                        className={`avatar lg ${
                          detail.ai_policy.allow_run || detail.ai_policy.allow_proxy
                            ? 'comp-agent'
                            : 'comp-daily'
                        }`}
                      >
                        {(detail.title[0] ?? 'K').toUpperCase()}
                      </span>
                      <div>
                        <h2>{detail.title}</h2>
                        <div className="pill-row">
                          <span className="badge">{detail.group_path}</span>
                          {detail.tags.map((tag) => (
                            <span key={tag} className="badge">
                              {tag}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                    <div className="pill-row">
                      {detail.password && (
                        <button
                          type="button"
                          className="btn primary"
                          title={`${t('复制密码', 'Copy Password')} (${formatShortcutDisplay('CommandOrControl+C')})`}
                          onClick={() =>
                            void handleCopy(detail.password, t('已复制密码', 'Password copied'), true)
                          }
                        >
                          <CopyIcon size={14} />
                          <span>{t('复制密码', 'Copy Password')}</span>
                        </button>
                      )}
                      {!isReadOnly && (
                        <>
                          <button
                            type="button"
                            className="btn ghost"
                            disabled={savingEntry}
                            title={`${t('编辑', 'Edit')} (${formatShortcutDisplay('CommandOrControl+E')})`}
                            onClick={() => {
                              setForm(formFromDetail(detail));
                              setShowFormPassword(false);
                              setEditorMode('edit');
                            }}
                          >
                            {t('编辑', 'Edit')}
                          </button>
                          <button
                            type="button"
                            className="btn danger-ghost icon-only"
                            disabled={savingEntry}
                            aria-label={
                              nav === 'trash'
                                ? t('永久删除条目', 'Delete permanently')
                                : t('移入回收站', 'Move to Trash')
                            }
                            onClick={() => void handleDeleteEntry(detail.uuid, nav === 'trash')}
                          >
                            <TrashIcon size={14} />
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        className="btn ghost icon-only"
                        aria-label={t('关闭', 'Close')}
                        onClick={() => setEntryModalOpen(false)}
                      >
                        <XIcon size={14} />
                      </button>
                    </div>
                  </div>

                  <div className="field-card">
                    <div className="field-row">
                      <span className="kv-k">{t('账号', 'Username')}</span>
                      <span className="field-val mono">{detail.username || '—'}</span>
                      {detail.username && (
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          title={`${t('复制账号', 'Copy Username')} (${formatShortcutDisplay('CommandOrControl+B')})`}
                          onClick={() =>
                            void handleCopy(detail.username, t('已复制账号', 'Username copied'))
                          }
                        >
                          <CopyIcon size={13} />
                        </button>
                      )}
                    </div>

                    <div className="field-row">
                      <span className="kv-k">{t('密码', 'Password')}</span>
                      <span className="field-val mono">
                        {detail.password ? (
                          <span className="secret-pill">
                            {showPassword ? detail.password : maskPassword(detail.password)}
                          </span>
                        ) : null}
                      </span>
                      {detail.password ? (
                        <div className="pill-row">
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            aria-label={
                              showPassword
                                ? t('隐藏密码', 'Hide password')
                                : t('显示密码', 'Show password')
                            }
                            onClick={() => setShowPassword((v) => !v)}
                          >
                            {showPassword ? <EyeOffIcon size={13} /> : <EyeIcon size={13} />}
                          </button>
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            aria-label={t('复制密码', 'Copy password')}
                            title={`${t('复制密码', 'Copy Password')} (${formatShortcutDisplay('CommandOrControl+C')})`}
                            onClick={() =>
                              void handleCopy(detail.password, t('已复制密码', 'Password copied'), true)
                            }
                          >
                            <CopyIcon size={13} />
                          </button>
                        </div>
                      ) : (
                        <span />
                      )}
                    </div>

                    {liveTotp && (
                      <div className="field-row">
                        <span className="kv-k">{t('验证码', 'TOTP')}</span>
                        <div className="totp-box">
                          <span className="totp-code mono">{formatTotpCode(liveTotp.code)}</span>
                          <span className="badge ok mono">{liveTotp.remaining}s</span>
                        </div>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          aria-label={t('复制动态验证码', 'Copy TOTP code')}
                          title={`${t('复制验证码', 'Copy TOTP')} (${formatShortcutDisplay('CommandOrControl+T')})`}
                          onClick={() =>
                            void handleCopy(liveTotp.code, t('已复制 2FA 验证码', '2FA code copied'), true)
                          }
                        >
                          <CopyIcon size={13} />
                        </button>
                      </div>
                    )}

                    {getEntryUrls(detail).length > 0 && (
                      <div className="field-row">
                        <span className="kv-k">{t('网址', 'URL')}</span>
                        <div className="url-detail-list">
                          {getEntryUrls(detail).map((entryUrl, idx) => (
                            <div key={`${entryUrl}-${idx}`} className="url-detail-item">
                              <span className="field-val mono">{entryUrl}</span>
                              <div className="pill-row">
                                <button
                                  type="button"
                                  className="btn ghost compact-btn"
                                  aria-label={t('打开网址', 'Open URL')}
                                  title={
                                    idx === 0
                                      ? `${t('打开网址', 'Open URL')} (${formatShortcutDisplay('CommandOrControl+Shift+U')})`
                                      : t('打开网址', 'Open URL')
                                  }
                                  onClick={() => void handleOpenEntryUrl(entryUrl)}
                                >
                                  <ExternalLinkIcon size={13} />
                                </button>
                                <button
                                  type="button"
                                  className="btn ghost compact-btn"
                                  aria-label={t('复制网址', 'Copy URL')}
                                  title={
                                    idx === 0
                                      ? `${t('复制网址', 'Copy URL')} (${formatShortcutDisplay('CommandOrControl+U')})`
                                      : t('复制网址', 'Copy URL')
                                  }
                                  onClick={() => void handleCopy(entryUrl, t('已复制网址', 'URL copied'))}
                                >
                                  <CopyIcon size={13} />
                                </button>
                              </div>
                            </div>
                          ))}
                        </div>
                        <span />
                      </div>
                    )}

                    <div className="field-row">
                      <span className="kv-k">{t('CLI 引用', 'CLI Reference')}</span>
                      <span className="field-val mono">{detail.reference}</span>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        onClick={() =>
                          void handleCopy(detail.reference, t('已复制 CLI 引用', 'CLI reference copied'))
                        }
                      >
                        <CopyIcon size={13} />
                      </button>
                    </div>

                    {detail.notes && (
                      <div className="field-row">
                        <span className="kv-k">{t('备注', 'Notes')}</span>
                        <span className="field-val">{detail.notes}</span>
                        <span />
                      </div>
                    )}
                  </div>

                  {detail.ssh_private_key_present && (
                    <div className="panel">
                      <div className="section-head">
                        <div className="title-with-icon">
                          <KeyIcon size={15} />
                          <h3>{t('SSH Agent', 'SSH Agent')}</h3>
                          <span className={`badge ${detail.ssh_loaded ? 'ok' : ''}`}>
                            {detail.ssh_loaded ? t('已加载', 'Loaded') : t('未加载', 'Not Loaded')}
                          </span>
                        </div>
                        <button
                          type="button"
                          className={`btn ${detail.ssh_loaded ? 'danger-ghost' : 'primary'} compact-btn`}
                          disabled={sshBusy}
                          onClick={() => void handleToggleEntrySshLoad()}
                        >
                          {detail.ssh_loaded ? t('卸载', 'Unload Key') : t('立即加载', 'Load Key')}
                        </button>
                      </div>
                      <div className="setting-list">
                        <div className="setting-row">
                          <span className="setting-title">
                            {t('允许用于 SSH Agent', 'Enable SSH Agent')}
                          </span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={detail.ssh_policy.allowed}
                            aria-label={t('允许用于 SSH Agent', 'Enable SSH Agent')}
                            disabled={isReadOnly || sshBusy}
                            className={`toggle-switch ${detail.ssh_policy.allowed ? 'on' : ''}`}
                            onClick={() =>
                              void handleUpdateSshPolicy({
                                ...detail.ssh_policy,
                                allowed: !detail.ssh_policy.allowed
                              })
                            }
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                        {detail.ssh_policy.allowed && (
                          <>
                            <div className="setting-row">
                              <span className="setting-title">
                                {t('解锁时自动加载', 'Load on Unlock')}
                              </span>
                              <button
                                type="button"
                                role="switch"
                                aria-checked={detail.ssh_policy.add_on_open}
                                aria-label={t('解锁时自动加载', 'Load on Unlock')}
                                disabled={isReadOnly || sshBusy}
                                className={`toggle-switch ${detail.ssh_policy.add_on_open ? 'on' : ''}`}
                                onClick={() =>
                                  void handleUpdateSshPolicy({
                                    ...detail.ssh_policy,
                                    add_on_open: !detail.ssh_policy.add_on_open
                                  })
                                }
                              >
                                <span className="toggle-knob" />
                              </button>
                            </div>
                            <div className="setting-row">
                              <span className="setting-title">
                                {t('锁定时移除', 'Remove on Lock')}
                              </span>
                              <button
                                type="button"
                                role="switch"
                                aria-checked={detail.ssh_policy.remove_on_close}
                                aria-label={t('锁定时移除', 'Remove on Lock')}
                                disabled={isReadOnly || sshBusy}
                                className={`toggle-switch ${detail.ssh_policy.remove_on_close ? 'on' : ''}`}
                                onClick={() =>
                                  void handleUpdateSshPolicy({
                                    ...detail.ssh_policy,
                                    remove_on_close: !detail.ssh_policy.remove_on_close
                                  })
                                }
                              >
                                <span className="toggle-knob" />
                              </button>
                            </div>
                            <div className="setting-row">
                              <span className="setting-title">
                                {t('签名时确认', 'Confirm Before Use')}
                              </span>
                              <button
                                type="button"
                                role="switch"
                                aria-checked={detail.ssh_policy.confirm}
                                aria-label={t('签名时确认', 'Confirm Before Use')}
                                disabled={isReadOnly || sshBusy}
                                className={`toggle-switch ${detail.ssh_policy.confirm ? 'on' : ''}`}
                                onClick={() =>
                                  void handleUpdateSshPolicy({
                                    ...detail.ssh_policy,
                                    confirm: !detail.ssh_policy.confirm
                                  })
                                }
                              >
                                <span className="toggle-knob" />
                              </button>
                            </div>
                            {detail.ssh_candidate_attachments.length > 0 && (
                              <div className="setting-row">
                                <label className="setting-title" htmlFor="ssh-att-select">
                                  {t('密钥附件', 'Key Attachment')}
                                </label>
                                <select
                                  id="ssh-att-select"
                                  className="input compact-select mono"
                                  disabled={isReadOnly || sshBusy}
                                  value={detail.ssh_policy.attachment_name ?? ''}
                                  onChange={(e) =>
                                    void handleUpdateSshPolicy({
                                      ...detail.ssh_policy,
                                      attachment_name: e.target.value || null
                                    })
                                  }
                                >
                                  <option value="">{t('全部', 'All')}</option>
                                  {detail.ssh_candidate_attachments.map((attName) => (
                                    <option key={attName} value={attName}>
                                      {attName}
                                    </option>
                                  ))}
                                </select>
                              </div>
                            )}
                          </>
                        )}
                      </div>
                    </div>
                  )}

                  {(detail.ai_policy.allow_run || detail.ai_policy.allow_proxy) && (
                    <div className="panel">
                      <div className="title-with-icon">
                        <BotIcon size={15} />
                        <h3>{t('AI CLI 授权策略', 'AI CLI Access Policy')}</h3>
                      </div>
                      <div className="pill-row">
                        {detail.ai_policy.allow_run && (
                          <span className="badge comp-agent">
                            {t('允许 wirepass run', 'Allow wirepass run')}
                          </span>
                        )}
                        {detail.ai_policy.allow_proxy && (
                          <span className="badge comp-agent">
                            {t('允许 wirepass proxy', 'Allow wirepass proxy')}
                          </span>
                        )}
                        {detail.ai_policy.require_biometric && (
                          <span className="badge warn">{t('需生物识别确认', 'Biometrics required')}</span>
                        )}
                        {detail.ai_policy.allowed_hosts.map((h) => (
                          <span key={h} className="badge mono">
                            {h}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {Object.keys(detail.custom_fields).length > 0 && (
                    <div className="field-card">
                      {Object.entries(detail.custom_fields).map(([k, v]) => (
                        <div key={k} className="field-row">
                          <span className="kv-k">{k}</span>
                          <span className="field-val mono">{v}</span>
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            onClick={() => void handleCopy(v, t(`已复制 ${k}`, `Copied ${k}`), true)}
                          >
                            <CopyIcon size={13} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  <div
                    className={`panel attachment-panel ${attachmentDragOver ? 'drag-over' : ''}`}
                    onDragOver={(e) => {
                      if (isReadOnly) {
                        return;
                      }
                      e.preventDefault();
                      e.stopPropagation();
                      if (!attachmentDragOver) {
                        setAttachmentDragOver(true);
                      }
                    }}
                    onDragLeave={(e) => {
                      if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                        setAttachmentDragOver(false);
                      }
                    }}
                    onDrop={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setAttachmentDragOver(false);
                      if (isReadOnly || !e.dataTransfer?.files?.length) {
                        return;
                      }
                      void handleImportAttachmentFiles(e.dataTransfer.files);
                    }}
                  >
                    <div className="section-head">
                      <div className="title-with-icon">
                        <PaperclipIcon size={15} />
                        <h3>{t('附件', 'Attachments')}</h3>
                        <span className="badge">{detail.attachments.length}</span>
                      </div>
                      {!isReadOnly && (
                        <>
                          {!isTauri && (
                            <input
                              ref={attachmentInputRef}
                              type="file"
                              multiple
                              className="sr-only"
                              onChange={(e) => {
                                if (e.target.files?.length) {
                                  void handleImportAttachmentFiles(e.target.files);
                                  e.target.value = '';
                                }
                              }}
                            />
                          )}
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            disabled={attachmentBusy}
                            onClick={() => void handlePickAttachment()}
                          >
                            <UploadIcon size={13} />
                            <span>{t('导入文件', 'Import File')}</span>
                          </button>
                        </>
                      )}
                    </div>
                    {detail.attachments.length === 0 ? (
                      !isReadOnly ? (
                        <button
                          type="button"
                          className="attachment-drop-empty clickable"
                          disabled={attachmentBusy}
                          onClick={() => void handlePickAttachment()}
                        >
                          <UploadIcon size={14} />
                          <span>{t('拖入文件或点击导入', 'Drop files here or click Import')}</span>
                        </button>
                      ) : (
                        <div className="attachment-drop-empty">
                          <span>{t('暂无附件', 'No attachments')}</span>
                        </div>
                      )
                    ) : (
                      <div className="card-list">
                        {detail.attachments.map((att) => (
                          <div key={att.name} className="attachment-row">
                            <div className="attachment-meta">
                              <PaperclipIcon size={13} className="muted-ico" />
                              <div className="entry-text">
                                <span className="entry-title">{att.name}</span>
                                <span className="entry-sub mono">{formatBytes(att.size_bytes)}</span>
                              </div>
                            </div>
                            <div className="attachment-actions">
                              <button
                                type="button"
                                className="btn ghost compact-btn"
                                disabled={attachmentBusy}
                                onClick={() => void handleViewAttachment(att.name)}
                              >
                                <EyeIcon size={13} />
                                <span>{t('查看', 'View')}</span>
                              </button>
                              <button
                                type="button"
                                className="btn ghost compact-btn"
                                disabled={attachmentBusy}
                                onClick={() => void handleSaveAttachment(att.name)}
                              >
                                <DownloadIcon size={13} />
                                <span>{t('保存', 'Save')}</span>
                              </button>
                              {!isReadOnly && (
                                <button
                                  type="button"
                                  className="btn danger-ghost compact-btn"
                                  aria-label={t(`删除附件 ${att.name}`, `Delete attachment ${att.name}`)}
                                  disabled={attachmentBusy}
                                  onClick={() => void handleDeleteAttachment(att.name)}
                                >
                                  <TrashIcon size={13} />
                                </button>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {detail.history.length > 0 && (
                    <div className="panel">
                      <div className="section-head">
                        <div className="title-with-icon">
                          <HistoryIcon size={15} />
                          <h3>{t('历史版本', 'History')}</h3>
                          <span className="badge">{detail.history.length}</span>
                        </div>
                      </div>
                      <div className="history-list">
                        {[...detail.history].reverse().map((snap) => {
                          const userChanged = snap.username !== detail.username;
                          return (
                            <div
                              key={`${snap.index}-${snap.updated_at}`}
                              className="history-row"
                              role="button"
                              tabIndex={0}
                              onClick={() => handleOpenHistory(snap)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  handleOpenHistory(snap);
                                }
                              }}
                            >
                              <div className="entry-text">
                                <span className="entry-title">{snap.title || '—'}</span>
                                <span className="entry-sub mono">
                                  {formatDateTime(snap.updated_at, locale)}
                                  {userChanged && snap.username ? ` · ${snap.username}` : ''}
                                </span>
                              </div>
                              <div className="history-meta-pills">
                                {snap.attachments.length > 0 && (
                                  <span className="dot-tag comp-neutral">
                                    <PaperclipIcon size={10} />
                                    <span>{snap.attachments.length}</span>
                                  </span>
                                )}
                                <button
                                  type="button"
                                  className="btn ghost compact-btn"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleOpenHistory(snap);
                                  }}
                                >
                                  <EyeIcon size={13} />
                                  <span>{t('查看', 'View')}</span>
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <div className="meta-footer mono">
                    <span>UUID: {detail.uuid}</span>
                    <span>
                      {t(
                        `更新: ${formatDateTime(detail.updated_at, locale)}`,
                        `Updated: ${formatDateTime(detail.updated_at, locale)}`
                      )}
                    </span>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      {selectedHistory && detail && (
        <div
          className="modal-backdrop centered top-layer"
          role="dialog"
          aria-label={t('历史版本快照', 'History snapshot')}
          onClick={() => setSelectedHistory(null)}
        >
          <div className="modal-card wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title">
                <HistoryIcon size={16} />
                <h3>{selectedHistory.title || t('历史版本', 'History Snapshot')}</h3>
                <span className="badge mono">{formatDateTime(selectedHistory.updated_at, locale)}</span>
              </div>
              <button
                type="button"
                className="btn ghost icon-only"
                aria-label={t('关闭', 'Close')}
                onClick={() => setSelectedHistory(null)}
              >
                <XIcon size={14} />
              </button>
            </div>
            <div className="modal-body">
              <div className="field-card">
                <div className="field-row">
                  <span className="kv-k">{t('标题', 'Title')}</span>
                  <span className="field-val">{selectedHistory.title || '—'}</span>
                  <span />
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('账号', 'Username')}</span>
                  <span className="field-val mono">{selectedHistory.username || '—'}</span>
                  {selectedHistory.username ? (
                    <button
                      type="button"
                      className="btn ghost compact-btn"
                      aria-label={t('复制账号', 'Copy username')}
                      onClick={() =>
                        void handleCopy(selectedHistory.username, t('已复制账号', 'Username copied'))
                      }
                    >
                      <CopyIcon size={13} />
                    </button>
                  ) : (
                    <span />
                  )}
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('密码', 'Password')}</span>
                  <span className="field-val mono">
                    {selectedHistory.password ? (
                      <span className="secret-pill">
                        {showHistoryPassword
                          ? selectedHistory.password
                          : maskPassword(selectedHistory.password)}
                      </span>
                    ) : (
                      '—'
                    )}
                  </span>
                  {selectedHistory.password ? (
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        aria-label={
                          showHistoryPassword
                            ? t('隐藏密码', 'Hide password')
                            : t('显示密码', 'Show password')
                        }
                        onClick={() => setShowHistoryPassword((v) => !v)}
                      >
                        {showHistoryPassword ? <EyeOffIcon size={13} /> : <EyeIcon size={13} />}
                      </button>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        aria-label={t('复制密码', 'Copy password')}
                        onClick={() =>
                          void handleCopy(
                            selectedHistory.password,
                            t('已复制历史密码', 'Previous password copied'),
                            true
                          )
                        }
                      >
                        <CopyIcon size={13} />
                      </button>
                    </div>
                  ) : (
                    <span />
                  )}
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('网址', 'URL')}</span>
                  {getEntryUrls(selectedHistory).length > 0 ? (
                    <div className="url-detail-list">
                      {getEntryUrls(selectedHistory).map((snapUrl, idx) => (
                        <div key={`${snapUrl}-${idx}`} className="url-detail-item">
                          <span className="field-val mono">{snapUrl}</span>
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            aria-label={t('复制网址', 'Copy URL')}
                            onClick={() => void handleCopy(snapUrl, t('已复制网址', 'URL copied'))}
                          >
                            <CopyIcon size={13} />
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <span className="field-val mono">—</span>
                  )}
                  <span />
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('标签', 'Tags')}</span>
                  <div className="pill-row">
                    {selectedHistory.tags.length > 0
                      ? selectedHistory.tags.map((tag) => (
                          <span key={tag} className="badge">
                            {tag}
                          </span>
                        ))
                      : '—'}
                  </div>
                  <span />
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('TOTP 密钥', 'TOTP Secret')}</span>
                  <span className="field-val mono">
                    {selectedHistory.totp_secret ? (
                      <span className="secret-pill">
                        {showHistoryTotp
                          ? selectedHistory.totp_secret
                          : maskPassword(selectedHistory.totp_secret)}
                      </span>
                    ) : (
                      '—'
                    )}
                  </span>
                  {selectedHistory.totp_secret ? (
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        aria-label={
                          showHistoryTotp
                            ? t('隐藏 TOTP 密钥', 'Hide TOTP secret')
                            : t('显示 TOTP 密钥', 'Show TOTP secret')
                        }
                        onClick={() => setShowHistoryTotp((v) => !v)}
                      >
                        {showHistoryTotp ? <EyeOffIcon size={13} /> : <EyeIcon size={13} />}
                      </button>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        aria-label={t('复制 TOTP 密钥', 'Copy TOTP secret')}
                        onClick={() =>
                          void handleCopy(
                            selectedHistory.totp_secret ?? '',
                            t('已复制 TOTP 密钥', 'TOTP secret copied'),
                            true
                          )
                        }
                      >
                        <CopyIcon size={13} />
                      </button>
                    </div>
                  ) : (
                    <span />
                  )}
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('SSH 密钥', 'SSH Key')}</span>
                  <span className="field-val">
                    <span className={`badge ${selectedHistory.ssh_private_key_present ? 'ok' : ''}`}>
                      {selectedHistory.ssh_private_key_present
                        ? t('包含私钥', 'Private Key Present')
                        : t('无', 'None')}
                    </span>
                  </span>
                  <span />
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('AI 授权', 'AI Policy')}</span>
                  <div className="pill-row">
                    {selectedHistory.ai_policy.allow_run || selectedHistory.ai_policy.allow_proxy ? (
                      <>
                        {selectedHistory.ai_policy.allow_run && (
                          <span className="badge comp-agent">
                            {t('允许 wirepass run', 'Allow wirepass run')}
                          </span>
                        )}
                        {selectedHistory.ai_policy.allow_proxy && (
                          <span className="badge comp-agent">
                            {t('允许 wirepass proxy', 'Allow wirepass proxy')}
                          </span>
                        )}
                        {selectedHistory.ai_policy.require_biometric && (
                          <span className="badge warn">
                            {t('需生物识别确认', 'Biometrics required')}
                          </span>
                        )}
                        {selectedHistory.ai_policy.allowed_hosts.map((h) => (
                          <span key={h} className="badge mono">
                            {h}
                          </span>
                        ))}
                        {selectedHistory.ai_policy.inject_header && (
                          <span className="badge mono">{selectedHistory.ai_policy.inject_header}</span>
                        )}
                      </>
                    ) : (
                      <span className="badge">{t('未启用', 'Disabled')}</span>
                    )}
                  </div>
                  <span />
                </div>
                <div className="field-row">
                  <span className="kv-k">{t('备注', 'Notes')}</span>
                  <span className="field-val snapshot-notes">{selectedHistory.notes || '—'}</span>
                  <span />
                </div>
              </div>

              {Object.keys(selectedHistory.custom_fields).length > 0 && (
                <div className="field-card">
                  {Object.entries(selectedHistory.custom_fields).map(([k, v]) => (
                    <div key={k} className="field-row">
                      <span className="kv-k">{k}</span>
                      <span className="field-val mono">{v}</span>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        onClick={() => void handleCopy(v, t(`已复制 ${k}`, `Copied ${k}`), true)}
                      >
                        <CopyIcon size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {selectedHistory.attachments.length > 0 && (
                <div className="panel">
                  <div className="title-with-icon">
                    <PaperclipIcon size={14} />
                    <h3>{t('历史附件', 'Snapshot Attachments')}</h3>
                    <span className="badge">{selectedHistory.attachments.length}</span>
                  </div>
                  <div className="card-list">
                    {selectedHistory.attachments.map((att) => (
                      <div key={att.name} className="attachment-row">
                        <div className="attachment-meta">
                          <PaperclipIcon size={13} className="muted-ico" />
                          <div className="entry-text">
                            <span className="entry-title">{att.name}</span>
                            <span className="entry-sub mono">{formatBytes(att.size_bytes)}</span>
                          </div>
                        </div>
                        <div className="attachment-actions">
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            disabled={attachmentBusy}
                            onClick={() =>
                              void handleViewHistoryAttachment(selectedHistory.index, att.name)
                            }
                          >
                            <EyeIcon size={13} />
                            <span>{t('查看', 'View')}</span>
                          </button>
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            disabled={attachmentBusy}
                            onClick={() =>
                              void handleSaveHistoryAttachment(selectedHistory.index, att.name)
                            }
                          >
                            <DownloadIcon size={13} />
                            <span>{t('保存', 'Save')}</span>
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
            {!isReadOnly && (
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn danger-ghost"
                  disabled={historyBusy}
                  onClick={() => void handleDeleteHistory(selectedHistory.index)}
                >
                  <TrashIcon size={14} />
                  <span>{t('删除记录', 'Delete Snapshot')}</span>
                </button>
                <button
                  type="button"
                  className="btn primary"
                  disabled={historyBusy}
                  onClick={() => void handleRestoreHistory(selectedHistory.index)}
                >
                  <RotateCcwIcon size={14} />
                  <span>{t('恢复此版本', 'Restore Version')}</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {loadedSshOpen && (
        <div
          className="modal-backdrop centered"
          role="dialog"
          aria-label={t('已加载 SSH 密钥', 'Loaded SSH Keys')}
          onClick={() => setLoadedSshOpen(false)}
        >
          <div className="modal-card wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title">
                <KeyIcon size={16} />
                <h3>{t('已加载 SSH 密钥', 'Loaded SSH Keys')}</h3>
                <span className="badge ok">{loadedSshEntries.length}</span>
              </div>
              <button
                type="button"
                className="btn ghost icon-only"
                aria-label={t('关闭', 'Close')}
                onClick={() => setLoadedSshOpen(false)}
              >
                <XIcon size={14} />
              </button>
            </div>
            <div className="modal-body">
              {loadedSshLoading ? (
                <div className="empty-box">{t('正在加载…', 'Loading…')}</div>
              ) : loadedSshEntries.length === 0 ? (
                <div className="empty-box">
                  {t('当前没有已加载的 SSH 密钥', 'No SSH keys loaded')}
                </div>
              ) : (
                <div className="card-list">
                  {loadedSshEntries.map((item) => (
                    <div key={item.uuid} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{item.title}</span>
                        <span className="entry-sub mono">
                          {formatGroupPath(item.group_path)}
                          {item.attachment_name ? ` · ${item.attachment_name}` : ''}
                        </span>
                      </div>
                      <div className="attachment-actions">
                        <span className={`badge ${item.auto_load ? 'ok' : ''}`}>
                          {item.auto_load ? t('自动', 'Auto') : t('手动', 'Manual')}
                        </span>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => handleJumpToEntry(item.uuid)}
                        >
                          {t('定位', 'Open')}
                        </button>
                        <button
                          type="button"
                          className="btn danger-ghost compact-btn"
                          disabled={sshBusy}
                          onClick={() => void handleUnloadLoadedSsh(item.uuid)}
                        >
                          {t('卸载', 'Unload')}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            {loadedSshEntries.length > 0 && (
              <div className="modal-footer end">
                <button
                  type="button"
                  className="btn danger-ghost"
                  disabled={sshBusy}
                  onClick={() => void handleClearAllLoadedSsh()}
                >
                  <TrashIcon size={14} />
                  <span>{t('全部清理', 'Clear All')}</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {attachmentPreview && (
        <div
          className="modal-backdrop centered top-layer"
          role="dialog"
          aria-label={t('附件预览', 'Attachment preview')}
          onClick={() => setAttachmentPreview(null)}
        >
          <div className="modal-card preview-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title">
                <PaperclipIcon size={15} />
                <h3>{attachmentPreview.name}</h3>
                <span className="badge mono">{formatBytes(attachmentPreview.size_bytes)}</span>
              </div>
              <div className="attachment-actions">
                {attachmentPreview.preview_kind === 'text' && attachmentPreviewText !== null && (
                  <button
                    type="button"
                    className="btn ghost compact-btn"
                    onClick={() =>
                      void handleCopy(
                        attachmentPreviewText,
                        t('已复制附件内容', 'Attachment content copied'),
                        true
                      )
                    }
                  >
                    <CopyIcon size={13} />
                    <span>{t('复制', 'Copy')}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn primary compact-btn"
                  onClick={() => void saveAttachmentData(attachmentPreview)}
                >
                  <DownloadIcon size={13} />
                  <span>{t('保存', 'Save')}</span>
                </button>
                <button
                  type="button"
                  className="btn ghost icon-only"
                  aria-label={t('关闭预览', 'Close preview')}
                  onClick={() => setAttachmentPreview(null)}
                >
                  <XIcon size={14} />
                </button>
              </div>
            </div>
            <div className="modal-body">
              <div className="preview-stage">
                {attachmentPreview.preview_kind === 'image' && attachmentPreviewUrl && (
                  <img
                    src={attachmentPreviewUrl}
                    alt={attachmentPreview.name}
                    className="preview-image"
                  />
                )}
                {attachmentPreview.preview_kind === 'pdf' && attachmentPreviewUrl && (
                  <iframe
                    src={attachmentPreviewUrl}
                    title={attachmentPreview.name}
                    className="preview-pdf"
                  />
                )}
                {attachmentPreview.preview_kind === 'text' && (
                  <pre className="preview-text mono">{attachmentPreviewText ?? ''}</pre>
                )}
                {attachmentPreview.preview_kind === 'none' && (
                  <div className="preview-fallback">
                    <PaperclipIcon size={28} className="muted-ico" />
                    <span className="preview-fallback-name">{attachmentPreview.name}</span>
                    <div className="preview-fallback-meta">
                      <span className="badge mono">
                        {formatBytes(attachmentPreview.size_bytes)}
                      </span>
                      <span className="badge mono">
                        {attachmentPreview.mime_type || 'application/octet-stream'}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn primary"
                      onClick={() => void saveAttachmentData(attachmentPreview)}
                    >
                      <DownloadIcon size={14} />
                      <span>{t('保存文件', 'Save File')}</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {quickPickOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-label={t('快速搜索复制', 'Quick pick')}
          onClick={() => setQuickPickOpen(false)}
        >
          <div className="modal-card quick-pick" onClick={(e) => e.stopPropagation()}>
            <div className="search-wrap lg">
              <SearchIcon size={15} className="search-ico" />
              <input
                id="quick-pick-search-input"
                className="search-input"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                autoFocus
                placeholder={t('搜索并按 Enter 复制密码…', 'Search and press Enter to copy password…')}
                value={quickPickQuery}
                onChange={(e) => setQuickPickQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && quickPickResults[0]) {
                    void handleQuickPickSelect(quickPickResults[0]);
                  }
                }}
              />
              {quickPickQuery.length > 0 && (
                <button
                  type="button"
                  className="search-clear-btn"
                  data-search-clear="quick-pick"
                  aria-label={t('清空搜索', 'Clear search')}
                  onClick={() => {
                    setQuickPickQuery('');
                    document.getElementById('quick-pick-search-input')?.focus();
                  }}
                >
                  <XIcon size={12} />
                </button>
              )}
            </div>
            <div className="card-list">
              {quickPickFolders.length === 0 && quickPickResults.length === 0 ? (
                <div className="empty-box">{t('未找到匹配结果', 'No matching results found')}</div>
              ) : (
                <>
                  {quickPickFolders.length > 0 && (
                    <>
                      <div className="list-section-head">
                        <span>{t('文件夹', 'Folders')}</span>
                        <span className="nav-count">{quickPickFolders.length}</span>
                      </div>
                      {quickPickFolders.map((folder) => (
                        <button
                          key={folder.uuid}
                          type="button"
                          className="entry-item"
                          onClick={() => {
                            setQuickPickOpen(false);
                            setQuery('');
                            openFolder(folder.uuid);
                          }}
                        >
                          <span className="folder-avatar">
                            <FolderIcon size={15} />
                          </span>
                          <span className="entry-text">
                            <span className="entry-title">{folder.name}</span>
                            {folder.path !== folder.name && (
                              <span className="entry-sub">{folder.path}</span>
                            )}
                          </span>
                          <span className="dot-tag comp-folder">{t('文件夹', 'Folder')}</span>
                          <ChevronRightIcon size={13} className="muted-ico" />
                        </button>
                      ))}
                    </>
                  )}
                  {quickPickResults.length > 0 && (
                    <>
                      {quickPickFolders.length > 0 && (
                        <div className="list-section-head">
                          <span>{t('条目', 'Items')}</span>
                          <span className="nav-count">{quickPickResults.length}</span>
                        </div>
                      )}
                      {quickPickResults.map((item) => (
                        <button
                          key={item.uuid}
                          type="button"
                          className="entry-item"
                          onClick={() => void handleQuickPickSelect(item)}
                        >
                          <span className="avatar comp-daily">
                            {(item.title[0] ?? 'K').toUpperCase()}
                          </span>
                          <span className="entry-text">
                            <span className="entry-title">{item.title}</span>
                            <span className="entry-sub">
                              {item.username || getEntryUrls(item)[0] || formatGroupPath(item.group_path)}
                            </span>
                            {item.match_snippet && (
                              <span className="entry-snippet">{item.match_snippet}</span>
                            )}
                          </span>
                          <CopyIcon size={14} />
                        </button>
                      ))}
                    </>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {entryMenu && (
        <div
          ref={entryMenuRef}
          className="context-menu"
          role="menu"
          aria-label={t('条目操作', 'Entry actions')}
          data-entry-context-menu={entryMenu.item.uuid}
          style={{ left: `${entryMenu.left}px`, top: `${entryMenu.top}px` }}
          onContextMenu={(e) => e.preventDefault()}
        >
          <button
            type="button"
            role="menuitem"
            className="context-menu-item"
            onClick={() => {
              const targetUuid = entryMenu.item.uuid;
              setEntryMenu(null);
              void client
                .getEntry(targetUuid)
                .then((d) =>
                  d.password
                    ? handleCopy(d.password, t('已复制密码', 'Password copied'), true)
                    : notify(t('该条目没有密码', 'Entry has no password'))
                )
                .catch(() => null);
            }}
          >
            <span>{t('复制密码', 'Copy Password')}</span>
            <span className="context-menu-shortcut mono">
              {formatShortcutDisplay('CommandOrControl+C')}
            </span>
          </button>
          {entryMenu.item.username && (
            <button
              type="button"
              role="menuitem"
              className="context-menu-item"
              onClick={() => {
                const username = entryMenu.item.username;
                setEntryMenu(null);
                void handleCopy(username, t('已复制账号', 'Username copied'));
              }}
            >
              <span>{t('复制账号', 'Copy Username')}</span>
              <span className="context-menu-shortcut mono">
                {formatShortcutDisplay('CommandOrControl+B')}
              </span>
            </button>
          )}
          {entryMenu.item.has_totp && (
            <button
              type="button"
              role="menuitem"
              className="context-menu-item"
              onClick={() => {
                const targetUuid = entryMenu.item.uuid;
                setEntryMenu(null);
                void client
                  .getEntryTotp(targetUuid)
                  .then((res) =>
                    handleCopy(res.code, t('已复制 2FA 验证码', '2FA code copied'), true)
                  )
                  .catch(() => null);
              }}
            >
              <span>{t('复制验证码', 'Copy TOTP')}</span>
              <span className="context-menu-shortcut mono">
                {formatShortcutDisplay('CommandOrControl+T')}
              </span>
            </button>
          )}
          {getEntryUrls(entryMenu.item).length > 0 && (
            <button
              type="button"
              role="menuitem"
              className="context-menu-item"
              onClick={() => {
                const firstUrl = getEntryUrls(entryMenu.item)[0] ?? '';
                setEntryMenu(null);
                if (firstUrl) {
                  void handleCopy(firstUrl, t('已复制网址', 'URL copied'));
                }
              }}
            >
              <span>{t('复制网址', 'Copy URL')}</span>
              <span className="context-menu-shortcut mono">
                {formatShortcutDisplay('CommandOrControl+U')}
              </span>
            </button>
          )}
          {!isReadOnly && (
            <>
              <div className="context-menu-divider" />
              <button
                type="button"
                role="menuitem"
                className="context-menu-item"
                disabled={savingEntry}
                onClick={() => {
                  const targetUuid = entryMenu.item.uuid;
                  setEntryMenu(null);
                  void client
                    .getEntry(targetUuid)
                    .then((d) => {
                      setSelectedUuid(d.uuid);
                      setDetail(d);
                      setForm(formFromDetail(d));
                      setShowFormPassword(false);
                      setEditorMode('edit');
                      setEntryModalOpen(true);
                    })
                    .catch(() => null);
                }}
              >
                <span>{t('编辑', 'Edit')}</span>
                <span className="context-menu-shortcut mono">
                  {formatShortcutDisplay('CommandOrControl+E')}
                </span>
              </button>
              {!entryMenu.item.in_recycle_bin && (
                <button
                  type="button"
                  role="menuitem"
                  className="context-menu-item"
                  data-context-action="clone"
                  disabled={savingEntry}
                  onClick={() => void handleCloneEntry(entryMenu.item)}
                >
                  <span>{t('克隆', 'Clone')}</span>
                  <span className="context-menu-shortcut mono">
                    {formatShortcutDisplay('CommandOrControl+D')}
                  </span>
                </button>
              )}
              <div className="context-menu-divider" />
              <button
                type="button"
                role="menuitem"
                className="context-menu-item danger"
                disabled={savingEntry}
                onClick={() =>
                  void handleDeleteEntry(entryMenu.item.uuid, entryMenu.item.in_recycle_bin)
                }
              >
                <span>
                  {entryMenu.item.in_recycle_bin
                    ? t('永久删除', 'Delete Permanently')
                    : t('移入回收站', 'Move to Trash')}
                </span>
              </button>
            </>
          )}
        </div>
      )}

      {passwordGeneratorModal}

    </div>

    <footer className="status-bar" aria-label={t('状态栏', 'Status bar')}>
      <div className="status-left">
        <span className={`state-line ${status && !status.locked ? 'ok' : ''}`}>
          <span className="state-dot" />
          {dbPath ? basenameOf(dbPath) : 'WirePass'}
        </span>
        {isReadOnly && <span className="status-pill warn">{t('只读', 'Read-only')}</span>}
        {status && !status.locked && (
          <>
            <span className="status-sep" />
            <span>
              {t(`${counts.active} 项`, `${counts.active} ${counts.active === 1 ? 'item' : 'items'}`)}
            </span>
          </>
        )}
        {status && status.ssh_loaded_keys > 0 && (
          <>
            <span className="status-sep" />
            <span className="status-ssh">
              {!status.locked ? (
                <button
                  type="button"
                  className="status-pill status-pill-btn"
                  aria-label={t('查看已加载 SSH 密钥', 'View loaded SSH keys')}
                  onClick={() => void handleOpenLoadedSshModal()}
                >
                  SSH {status.ssh_loaded_keys}
                </button>
              ) : (
                <span className="status-pill">SSH {status.ssh_loaded_keys}</span>
              )}
              <button
                type="button"
                className="clip-clear-btn"
                aria-label={t('清理 SSH 密钥', 'Clear SSH keys')}
                title={t('清理 SSH 密钥', 'Clear SSH keys')}
                onClick={() => void handleClearSshKeys()}
              >
                <XIcon size={10} />
              </button>
            </span>
          </>
        )}
        {toast && (
          <>
            <span className="status-sep" />
            <span className="status-msg" role="status">
              {toast}
            </span>
          </>
        )}
      </div>
      <div className="status-right">
        {updateInfo?.update_available && (
          <button
            type="button"
            className="status-pill warn"
            style={{ cursor: 'pointer' }}
            onClick={() => setNav('settings')}
          >
            {t(`新版本 v${updateInfo.latest_version}`, `Update v${updateInfo.latest_version}`)}
          </button>
        )}
        {clipboardTimer && (
          <div className="clip-meter" aria-label={t('剪贴板清空倒计时', 'Clipboard clear countdown')}>
            <span className="clip-label mono">
              {t(`剪贴板 ${clipRemainSecs}s`, `Clipboard ${clipRemainSecs}s`)}
            </span>
            <div
              className="clip-progress"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={Math.round(clipboardTimer.totalMs / 1000)}
              aria-valuenow={clipRemainSecs}
            >
              <div className="clip-progress-fill" style={{ width: `${clipPct}%` }} />
            </div>
            <button
              type="button"
              className="clip-clear-btn"
              aria-label={t('立即清空剪贴板', 'Clear clipboard now')}
              title={t('立即清空', 'Clear now')}
              onClick={() => void handleClearClipboardNow()}
            >
              <XIcon size={11} />
            </button>
          </div>
        )}
      </div>
    </footer>
    </div>
  );
}

export { DEFAULT_AI_POLICY };
