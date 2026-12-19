import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AgentLease,
  AiEntryPolicy,
  AuditEvent,
  BackupStatusDto,
  BackupTargetConfig,
  BrowserIntegrationStatus,
  CliAndSkillStatus,
  DaemonClient,
  DaemonStatus,
  DetectedBiometricDevice,
  EntryDetailDto,
  EntryMutationInput,
  EntrySummaryDto,
  GroupNodeDto,
  SyncStatusDto,
  SyncTarget,
  UpdateCheckResult
} from './api';
import {
  ArrowLeftIcon,
  BotIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CompassIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  FolderIcon,
  KeyIcon,
  LayersIcon,
  ListIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  XIcon
} from './icons';
import {
  DEFAULT_SETTINGS,
  DesktopSettings,
  SettingsPage,
  formatShortcutDisplay,
  matchesShortcut
} from './settings';
import { SetupWizard } from './wizard';

type NavView =
  | 'all'
  | 'ai'
  | 'trash'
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
  url: string;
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
  url: '',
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

const ACTION_LABELS: Record<string, string> = {
  unlock: '主密码解锁',
  unlock_quick: '生物识别快速解锁',
  lock: '锁定数据库',
  group_create: '新建分组',
  entry_create: '新建条目',
  entry_update: '编辑条目',
  entry_read: '查看条目',
  entry_delete: '删除条目',
  database_merge: '合并同步',
  browser_fill: '浏览器填充',
  browser_totp: '浏览器验证码',
  cli_run: 'CLI 命令注入',
  cli_proxy: 'CLI 代理请求',
  cli_totp: 'CLI 验证码',
  lease_revoke: '吊销 AI 租约',
  quick_enroll: '启用快速解锁',
  quick_clear: '清除快速解锁',
  config_update: '更新安全设置',
  ssh_agent_load: '加载 SSH 密钥',
  ssh_agent_clear: '清理 SSH 密钥',
  ssh_sign: 'SSH 代理签名',
  multi_backup_config: '更新多云备份',
  multi_backup_run: '执行多云备份'
};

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
  return {
    title: d.title,
    groupUuid: d.group_uuid,
    username: d.username,
    password: d.password,
    url: d.url,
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
  const [showHistory, setShowHistory] = useState(false);
  const [liveTotp, setLiveTotp] = useState<{ code: string; remaining: number } | null>(null);

  const [nav, setNav] = useState<NavView>('all');
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const wasUnlockedRef = useRef(false);
  const [query, setQuery] = useState('');
  const [searchResults, setSearchResults] = useState<EntrySummaryDto[] | null>(null);
  const [quickPickOpen, setQuickPickOpen] = useState(false);
  const [quickPickQuery, setQuickPickQuery] = useState('');
  const [quickPickSearch, setQuickPickSearch] = useState<EntrySummaryDto[] | null>(null);

  const [editorMode, setEditorMode] = useState<'view' | 'create' | 'edit'>('view');
  const [form, setForm] = useState<EntryFormState>(EMPTY_FORM);
  const [showFormPassword, setShowFormPassword] = useState(false);

  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [lockMenuOpen, setLockMenuOpen] = useState(false);
  const lockMenuRef = useRef<HTMLDivElement | null>(null);

  const [masterPass, setMasterPass] = useState('');
  const [showMasterPass, setShowMasterPass] = useState(false);
  const [unlockKeyfile, setUnlockKeyfile] = useState('');
  const [unlockReadOnly, setUnlockReadOnly] = useState(false);
  const [unlocking, setUnlocking] = useState(false);

  const [bioDevices, setBioDevices] = useState<DetectedBiometricDevice[]>([]);
  const [leases, setLeases] = useState<AgentLease[]>([]);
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
      const [sStat, bStat] = await Promise.all([
        client.syncStatus().catch(() => null),
        client.backupStatus().catch(() => null)
      ]);
      setSyncStatus(sStat);
      setBackupStatus(bStat);

      if (!st.locked) {
        const [groups, list, leaseList, audit] = await Promise.all([
          client.listGroups(),
          client.listEntries(true),
          client.cliLeases().catch(() => []),
          client.auditEvents().catch(() => [])
        ]);
        setGroupRoot(groups);
        setEntries(list);
        setLeases(leaseList);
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
        setEditorMode('view');
        setAddingGroup(false);
        const audit = await client.auditEvents().catch(() => []);
        setAuditEvents(audit);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '无法连接本地 WirePass 守护进程');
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
          notify(res.update_available ? `发现新版本 v${res.latest_version}` : '当前已是最新版本');
        }
      } catch (err) {
        if (!silent) {
          setError(typeof err === 'string' ? err : '检查更新失败');
        }
      } finally {
        if (!silent) {
          setCheckingUpdate(false);
        }
      }
    },
    [tauriInvoke, notify]
  );

  const handleInstallUpdate = useCallback(async () => {
    if (!tauriInvoke || !updateInfo?.download_url) {
      return;
    }
    setInstallingUpdate(true);
    setError(null);
    try {
      const msg = await tauriInvoke<string>('install_app_update', {
        downloadUrl: updateInfo.download_url,
        assetName: updateInfo.asset_name,
        expectedSha256: updateInfo.asset_sha256
      });
      notify(msg);
    } catch (err) {
      setError(typeof err === 'string' ? err : '更新失败');
    } finally {
      setInstallingUpdate(false);
    }
  }, [tauriInvoke, updateInfo, notify]);

  const handleOpenReleasePage = useCallback(
    async (url: string) => {
      if (!tauriInvoke) {
        window.open(url, '_blank', 'noopener,noreferrer');
        return;
      }
      try {
        await tauriInvoke('open_external_url', { url });
      } catch (err) {
        setError(typeof err === 'string' ? err : '无法打开发布页');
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
        if (res.shortcut_conflict) {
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
          setError(typeof err === 'string' ? err : '初始化桌面服务失败');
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
  }, [tauriInvoke, initial.forceWizard, refreshIntegrations, handleCheckUpdate]);

  useEffect(() => {
    if (token) {
      void refresh();
    }
  }, [token, refresh]);

  useEffect(() => {
    if (!selectedUuid || !status || status.locked) {
      setDetail(null);
      setLiveTotp(null);
      return;
    }
    let active = true;
    setShowPassword(false);
    setShowHistory(false);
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
          setError(err instanceof Error ? err.message : '读取条目失败');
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
      const ancestors = findGroupAncestors(groupRoot, uuid);
      if (ancestors.length > 1) {
        setExpandedGroups((prev) => {
          const next = new Set(prev);
          for (const id of ancestors.slice(0, -1)) {
            next.add(id);
          }
          return next;
        });
      }
    },
    [groupRoot]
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
    if (isReadOnly) {
      return;
    }
    const activeGroupUuid = nav.startsWith('group:')
      ? nav.slice(6)
      : groupRoot?.uuid ?? flatGroups[0]?.uuid ?? '';
    setForm({
      ...EMPTY_FORM,
      groupUuid: activeGroupUuid,
      allowRun: nav === 'ai'
    });
    setShowFormPassword(false);
    setEditorMode('create');
    if (nav === 'biometrics' || nav === 'audit' || nav === 'settings' || nav === 'trash') {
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
        notify(nextStatus.ssh_loaded_keys > 0 ? '已锁定数据库，SSH 密钥保持加载' : '已锁定数据库');
      } catch (err) {
        setError(err instanceof Error ? err.message : '锁定失败');
      }
    },
    [client, refresh, notify]
  );

  const handleClearSshKeys = useCallback(async () => {
    try {
      const nextStatus = await client.clearSshKeys();
      setStatus(nextStatus);
      await refresh();
      notify('已清理 SSH 密钥');
    } catch (err) {
      setError(err instanceof Error ? err.message : '清理 SSH 密钥失败');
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
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (lockMenuOpen) {
          setLockMenuOpen(false);
        } else if (quickPickOpen) {
          setQuickPickOpen(false);
        } else if (editorMode !== 'view') {
          setEditorMode('view');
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
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [settings, status, lockMenuOpen, quickPickOpen, editorMode, openCreateForm, handleLock]);

  useEffect(() => {
    const onSummon = () => {
      if (status && !status.locked) {
        setQuickPickQuery('');
        setQuickPickOpen(true);
      } else {
        setShowWizard(false);
        setNav('all');
        window.setTimeout(() => {
          document.getElementById('unlock-pass')?.focus();
        }, 40);
      }
    };
    const onOpenSettings = () => {
      setShowWizard(false);
      setNav('settings');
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
    window.addEventListener('wirepass-summon', onSummon);
    window.addEventListener('wirepass-quick-pick', onSummon);
    window.addEventListener('wirepass-open-settings', onOpenSettings);
    window.addEventListener('wirepass-new-entry', onNewEntry);
    window.addEventListener('wirepass-lock', onLockEvent);
    window.addEventListener('wirepass-state-changed', onStateChanged);
    return () => {
      window.removeEventListener('wirepass-summon', onSummon);
      window.removeEventListener('wirepass-quick-pick', onSummon);
      window.removeEventListener('wirepass-open-settings', onOpenSettings);
      window.removeEventListener('wirepass-new-entry', onNewEntry);
      window.removeEventListener('wirepass-lock', onLockEvent);
      window.removeEventListener('wirepass-state-changed', onStateChanged);
    };
  }, [status, openCreateForm, handleLock, refresh]);

  async function handleCopy(text: string, label = '已复制', concealed = false) {
    if (concealed && !text) {
      return;
    }
    try {
      if (concealed && token) {
        const secs = Math.max(5, settings.clipboard_clear_secs);
        await client.copyConcealed(text, secs);
        const now = Date.now();
        setNowMs(now);
        setClipboardTimer({ expiresAt: now + secs * 1000, totalMs: secs * 1000 });
        notify(label);
      } else {
        await navigator.clipboard.writeText(text);
        notify(label);
      }
    } catch {
      try {
        await navigator.clipboard.writeText(text);
        notify(label);
      } catch {
        setError('复制失败，请检查系统剪贴板权限');
      }
    }
  }

  async function handleClearClipboardNow() {
    setClipboardTimer(null);
    if (token) {
      await client.clearClipboard().catch(() => null);
    }
    await navigator.clipboard.writeText('').catch(() => null);
    notify('已清空剪贴板');
  }

  async function handleUnlock() {
    if (!masterPass && !unlockKeyfile.trim()) {
      setError('请输入主密码或选择密钥文件');
      return;
    }
    setUnlocking(true);
    setError(null);
    try {
      await client.unlock(masterPass || null, unlockKeyfile.trim() || null, true, unlockReadOnly);
      setMasterPass('');
      await refresh();
      notify(unlockReadOnly ? '已只读打开数据库' : '数据库已解锁');
    } catch (err) {
      setError(err instanceof Error ? err.message : '解锁失败，请核对主密码或密钥文件');
    } finally {
      setUnlocking(false);
    }
  }

  async function handleQuickUnlock(slotId: string) {
    setUnlocking(true);
    setError(null);
    try {
      await client.quickUnlock(slotId, undefined, unlockReadOnly);
      await refresh();
      notify(unlockReadOnly ? '已只读打开数据库' : '生物识别解锁成功');
    } catch (err) {
      setError(err instanceof Error ? err.message : '快速解锁失败，请使用主密码');
    } finally {
      setUnlocking(false);
    }
  }

  async function handleSaveEntry() {
    if (isReadOnly) {
      return;
    }
    if (!form.title.trim()) {
      setError('请填写条目标题');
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
      url: form.url.trim(),
      notes: form.notes,
      tags,
      totp_secret: form.totpSecret.trim() || null,
      ssh_private_key: form.sshPrivateKey.trim() || null,
      ai_policy: aiPolicy
    };

    try {
      setError(null);
      const saved =
        editorMode === 'edit' && detail
          ? await client.updateEntry(detail.uuid, payload)
          : await client.createEntry(payload);
      setEditorMode('view');
      await refresh();
      setSelectedUuid(saved.uuid);
      setDetail(saved);
      notify(editorMode === 'edit' ? '已更新' : '已新建');
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存条目失败');
    }
  }

  async function handleDeleteEntry(uuid: string, permanent: boolean) {
    if (isReadOnly) {
      return;
    }
    try {
      await client.deleteEntry(uuid, permanent);
      setSelectedUuid(null);
      setDetail(null);
      setEditorMode('view');
      await refresh();
      notify(permanent ? '已永久删除条目' : '已移入回收站');
    } catch (err) {
      setError(err instanceof Error ? err.message : '删除失败');
    }
  }

  async function handleCreateGroup() {
    if (isReadOnly) {
      setAddingGroup(false);
      return;
    }
    const name = newGroupName.trim();
    if (!name) {
      setAddingGroup(false);
      return;
    }
    const parentUuid = nav.startsWith('group:') ? nav.slice(6) : groupRoot?.uuid ?? null;
    try {
      const created = await client.createGroup(name, parentUuid);
      setNewGroupName('');
      setAddingGroup(false);
      if (parentUuid) {
        setExpandedGroups((prev) => new Set(prev).add(parentUuid));
      }
      await refresh();
      setNav(`group:${created.uuid}`);
      notify(`已新建分组「${name}」`);
    } catch (err) {
      setError(err instanceof Error ? err.message : '新建分组失败');
    }
  }

  async function handleMergeExternal() {
    try {
      const report = await client.runSync();
      await refresh();
      if (report.action === 'up_to_date') {
        notify('已是最新');
      } else if (report.action === 'uploaded') {
        notify('已上传至远端');
      } else if (report.action === 'downloaded') {
        notify('已从远端更新');
      } else {
        notify(
          `同步完成：新增 ${report.entries_added}，更新 ${report.entries_updated}，删除 ${report.entries_deleted}`
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '合并同步失败');
    }
  }

  async function handleGenerateIntoForm(mode: 'password' | 'passphrase') {
    try {
      const res = await client.generatePassword(mode, {
        length: settings.gen_password_length,
        symbols: settings.gen_include_symbols,
        words: settings.gen_passphrase_words,
        separator: settings.gen_passphrase_separator
      });
      setForm((prev) => ({ ...prev, password: res.value }));
      setShowFormPassword(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : '生成密码失败');
    }
  }

  async function handleQuickPickSelect(entry: EntrySummaryDto) {
    try {
      const full = await client.getEntry(entry.uuid);
      if (full.password) {
        await handleCopy(full.password, `已复制「${entry.title}」密码`, true);
      }
      setQuickPickOpen(false);
      setSelectedUuid(entry.uuid);
    } catch (err) {
      setError(err instanceof Error ? err.message : '读取条目失败');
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
      notify('设置已保存并立即生效');
    } catch (err) {
      const msg = typeof err === 'string' ? err : err instanceof Error ? err.message : '保存设置失败';
      setError(msg);
      if (msg.includes('快捷键')) {
        setShortcutConflict(msg);
      }
    }
  }

  async function handleToggleBrowser(browserId: string, enabled: boolean, extId?: string) {
    if (!tauriInvoke) {
      setBrowsers((prev) => prev.map((b) => (b.id === browserId ? { ...b, enabled } : b)));
      notify(enabled ? `已启用 ${browserId} 集成` : `已停用 ${browserId} 集成`);
      return;
    }
    try {
      const updated = await tauriInvoke<BrowserIntegrationStatus[]>('set_browser_integration', {
        browser: browserId,
        enabled,
        extensionId: extId ?? null
      });
      setBrowsers(updated);
      notify(enabled ? `已启用 ${browserId}` : `已停用 ${browserId}`);
    } catch (err) {
      setError(typeof err === 'string' ? err : '配置浏览器集成失败');
    }
  }

  async function handleInstallCli() {
    if (!tauriInvoke) {
      notify('桌面安装包内支持一键安装 wirepass CLI');
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('install_cli_to_path');
      setCliStatus(updated);
      notify(`已安装 CLI 到 ${updated.cli_path}`);
    } catch (err) {
      setError(typeof err === 'string' ? err : '安装 CLI 失败');
    }
  }

  async function handleUninstallCli() {
    if (!tauriInvoke) {
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('uninstall_cli');
      setCliStatus(updated);
      notify('已卸载 wirepass CLI 符号链接');
    } catch (err) {
      setError(typeof err === 'string' ? err : '卸载 CLI 失败');
    }
  }

  async function handleInstallSkill() {
    if (!tauriInvoke) {
      notify('桌面安装包内支持一键安装 AI Skill');
      return;
    }
    try {
      const updated = await tauriInvoke<CliAndSkillStatus>('install_ai_skill');
      setCliStatus(updated);
      notify(`已安装技能至 ${updated.skill_paths.length} 个目录`);
    } catch (err) {
      setError(typeof err === 'string' ? err : '安装 AI Skill 失败');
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
    setCanDismissWizard(true);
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
    setCanDismissWizard(true);
    void refreshIntegrations();
  }

  if (booting) {
    return (
      <div className="wizard-screen">
        <div className="unlock-box">
          <div className="unlock-icon">
            <ShieldIcon size={24} />
          </div>
          <h2>正在启动 WirePass…</h2>
        </div>
      </div>
    );
  }

  if (showWizard) {
    return (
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
        onFinish={() => {
          setShowWizard(false);
          void refresh();
        }}
      />
    );
  }

  const isVaultView =
    nav === 'all' || nav === 'ai' || nav === 'trash' || nav.startsWith('group:');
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
              aria-label={expanded ? `折叠 ${node.name}` : `展开 ${node.name}`}
              onClick={() => toggleGroupExpanded(node.uuid)}
            >
              {expanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />}
            </button>
          ) : (
            <span className="tree-spacer" />
          )}
          <button
            type="button"
            className={`nav-item group-item ${nav === `group:${node.uuid}` ? 'active' : ''}`}
            style={{ flex: 1, minWidth: 0, paddingLeft: '6px' }}
            onClick={() => openFolder(node.uuid)}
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
      <aside className="sidebar" aria-label="主导航">
        <div className="sidebar-brand">
          <span className="brand-badge">
            <ShieldIcon size={18} />
          </span>
          <div className="brand-copy">
            <span className="brand-name">WirePass</span>
            <span className={`state-line ${status && !status.locked ? 'ok' : ''}`}>
              <span className="state-dot" />
              {status ? (status.locked ? '已锁定' : status.read_only ? '已解锁 · 只读' : '已解锁') : '未连接'}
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
              <span className="nav-label">全部条目</span>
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
              <span className="nav-label">AI 可调用</span>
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
              <span className="nav-label">回收站</span>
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
                    分组
                  </button>
                  {!isReadOnly && (
                    <button
                      type="button"
                      className="group-add-btn"
                      aria-label="新建分组"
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
                      placeholder="分组名称"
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
              className={`nav-item ${nav === 'biometrics' ? 'active' : ''}`}
              onClick={() => setNav('biometrics')}
            >
              <FingerprintIcon size={15} />
              <span className="nav-label">指纹与租约</span>
              <span className="nav-count">{bioDevices.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'audit' ? 'active' : ''}`}
              onClick={() => setNav('audit')}
            >
              <ListIcon size={15} />
              <span className="nav-label">安全日志</span>
              <span className="nav-count">{auditEvents.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'settings' ? 'active' : ''}`}
              onClick={() => setNav('settings')}
            >
              <SettingsIcon size={15} />
              <span className="nav-label">设置</span>
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          {status && !status.locked ? (
            <div className="lock-split" ref={lockMenuRef}>
              {lockMenuOpen && (
                <div className="lock-menu" role="menu" aria-label="锁定选项">
                  <button
                    type="button"
                    role="menuitem"
                    className="lock-menu-item danger"
                    onClick={() => {
                      setLockMenuOpen(false);
                      void handleLock(false);
                    }}
                  >
                    <span>锁定全部</span>
                    <span className="lock-menu-tag">清空 SSH</span>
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
                    <span>仅锁数据库</span>
                    <span className="lock-menu-tag">保留 SSH</span>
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
                        <span>仅清理 SSH</span>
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
                <span>{settings.ssh_agent_clear_on_lock ? '锁定全部' : '仅锁库'}</span>
              </button>
              <button
                type="button"
                className="foot-btn danger split-caret"
                aria-label="选择锁定范围"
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
              <span>切换库</span>
            </button>
          )}
          <button
            type="button"
            className="foot-btn icon-only"
            aria-label="应用设置"
            onClick={() => setNav('settings')}
          >
            <SettingsIcon size={14} />
          </button>
        </div>
      </aside>

      <main className="main-stage">
        {error && (
          <div className="banner" role="alert">
            <span>{error}</span>
            <button
              type="button"
              className="banner-close"
              aria-label="关闭错误提示"
              onClick={() => setError(null)}
            >
              ×
            </button>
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
            onSaveBackupConfig={async (targets: BackupTargetConfig[], intervalMins: number) => {
              const updated = await client.saveBackupConfig(targets, intervalMins);
              setBackupStatus(updated);
              if (tauriInvoke) {
                await tauriInvoke('save_backup_config_pref', {
                  targets,
                  intervalMins
                }).catch(() => null);
              }
              notify('多云备份设置已保存');
            }}
            onRunBackup={async () => {
              const report = await client.runBackup();
              await refresh();
              if (report.copied > 0) {
                notify(`已备份至 ${report.copied} 个目录`);
              } else if (report.failed > 0) {
                notify(`备份异常：${report.failed} 个目录失败`);
              } else {
                notify('备份已是最新，无变更');
              }
              return report;
            }}
            onPickBackupFolder={async () =>
              tauriInvoke ? tauriInvoke<string | null>('pick_backup_folder') : null
            }
            onCheckUpdate={() => handleCheckUpdate(false)}
            onInstallUpdate={handleInstallUpdate}
            onOpenReleasePage={handleOpenReleasePage}
            onSaveSettings={handleSaveSettings}
            onResetCircuit={async () => {
              await client.updateConfig({ reset_circuit: true });
              await refresh();
              notify('已解除浏览器熔断状态');
            }}
            onClearQuickUnlock={async () => {
              await client.clearQuickUnlock();
              await refresh();
              notify('已清除快速解锁缓存');
            }}
            onClearSshKeys={handleClearSshKeys}
            onSaveSync={async (target: SyncTarget) => {
              const updated = await client.saveSyncConfig(target);
              setSyncStatus(updated);
              if (tauriInvoke) {
                await tauriInvoke('save_sync_target_pref', { target }).catch(() => null);
              }
              notify('同步配置已保存');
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
              notify('已更新本地服务连接');
            }}
            onOpenWizard={() => {
              setCanDismissWizard(true);
              setShowWizard(true);
            }}
            onCopyText={(text, label) => handleCopy(text, label, false)}
          />
        )}

        {nav === 'biometrics' && (
          <section className="page-grid" aria-label="指纹设备与 AI 租约">
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FingerprintIcon size={16} />
                  <h2>生物识别设备</h2>
                </div>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void refresh()}
                >
                  <RefreshIcon size={13} />
                  <span>刷新</span>
                </button>
              </div>
              <div className="card-list">
                {bioDevices.length === 0 ? (
                  <div className="empty-box">未检测到内置或外部指纹设备</div>
                ) : (
                  bioDevices.map((d) => (
                    <div key={d.id} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{d.name}</span>
                        <span className="entry-sub mono">
                          {d.driver} · {d.transport}
                        </span>
                      </div>
                      <span className="badge ok">
                        {d.supports_hmac_secret ? 'HMAC-Secret' : d.trust_boundary}
                      </span>
                    </div>
                  ))
                )}
              </div>

              {status && status.quick_unlock_slots.length > 0 && (
                <>
                  <div className="section-head">
                    <h3>快速解锁会话</h3>
                    <button
                      type="button"
                      className="btn danger-ghost compact-btn"
                      onClick={() =>
                        void client
                          .clearQuickUnlock()
                          .then(() => refresh())
                          .then(() => notify('已清除快速解锁缓存'))
                      }
                    >
                      清除全部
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
                          {slot.hardware_bound ? '硬件绑定' : '系统生物识别'}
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
                  <BotIcon size={16} />
                  <h2>活跃 AI CLI 租约</h2>
                </div>
                <span className="badge">{leases.length}</span>
              </div>
              <div className="card-list">
                {leases.length === 0 ? (
                  <div className="empty-box">当前无活跃 CLI 租约</div>
                ) : (
                  leases.map((lease) => (
                    <div key={lease.lease_id} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">{lease.caller}</span>
                        <span className="entry-sub mono">
                          剩余 {lease.remaining_uses} 次 · 截止 {lease.expires_at}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn danger-ghost compact-btn"
                        onClick={() =>
                          void client
                            .revokeLease(lease.lease_id)
                            .then(() => refresh())
                            .then(() => notify('已吊销租约'))
                        }
                      >
                        吊销
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}

        {nav === 'audit' && (
          <section className="page-single" aria-label="防篡改安全日志">
            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <ListIcon size={16} />
                  <h2>安全日志</h2>
                </div>
                <button
                  type="button"
                  className="btn ghost compact-btn"
                  onClick={() => void refresh()}
                >
                  <RefreshIcon size={13} />
                  <span>刷新</span>
                </button>
              </div>
              <div className="card-list">
                {auditEvents.length === 0 ? (
                  <div className="empty-box">暂无安全日志</div>
                ) : (
                  [...auditEvents].reverse().map((ev) => (
                    <div key={ev.seq} className="device-card">
                      <div className="entry-text">
                        <span className="entry-title">
                          #{ev.seq} · {ACTION_LABELS[ev.action] ?? ev.action}
                        </span>
                        <span className="entry-sub mono">
                          {ev.timestamp} · {ev.actor} · {ev.target}
                        </span>
                      </div>
                      <span
                        className={`badge ${ev.outcome === 'allow' || ev.outcome === 'ok' ? 'ok' : 'danger'}`}
                      >
                        {ev.outcome}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}

        {isVaultView && (!status || status.locked) && (
          <section className="center-stage" aria-label="解锁数据库">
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
                      disabled={unlocking}
                      onClick={() => void handleQuickUnlock(slot.slot_id)}
                    >
                      <FingerprintIcon size={16} />
                      <span>生物识别快速解锁 · {slot.label}</span>
                    </button>
                  ))}
                </div>
              )}

              <div className="form-grid full">
                <div className="field-group">
                  <label className="field-label" htmlFor="unlock-pass">
                    主密码
                  </label>
                  <div className="input-row">
                    <input
                      id="unlock-pass"
                      className="input"
                      type={showMasterPass ? 'text' : 'password'}
                      placeholder="输入主密码"
                      value={masterPass}
                      onChange={(e) => setMasterPass(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          void handleUnlock();
                        }
                      }}
                    />
                    <button
                      type="button"
                      className="btn ghost icon-only"
                      aria-label={showMasterPass ? '隐藏主密码' : '显示主密码'}
                      onClick={() => setShowMasterPass((v) => !v)}
                    >
                      {showMasterPass ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                    </button>
                  </div>
                </div>

                {(unlockKeyfile || isTauri) && (
                  <div className="field-group">
                    <label className="field-label" htmlFor="unlock-kf">
                      密钥文件
                    </label>
                    <div className="input-row">
                      <input
                        id="unlock-kf"
                        className="input mono"
                        placeholder="留空则不使用"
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
                          选择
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
                  <span>只读打开</span>
                </label>

                <button
                  type="button"
                  className={`btn ${status && status.quick_unlock_slots.length > 0 ? 'ghost' : 'primary'} full`}
                  disabled={unlocking || !token}
                  onClick={() => void handleUnlock()}
                >
                  <KeyIcon size={15} />
                  <span>{unlocking ? '正在解锁…' : '解锁'}</span>
                </button>
              </div>

              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setCanDismissWizard(Boolean(token));
                  setShowWizard(true);
                }}
              >
                切换或新建数据库
              </button>
            </div>
          </section>
        )}

        {isVaultView && status && !status.locked && (
          <div className="vault-columns">
            <section className="list-column" aria-label="密码条目列表">
              <div className="list-toolbar">
                <div className="search-wrap">
                  <SearchIcon size={14} className="search-ico" />
                  <input
                    className="search-input"
                    aria-label="搜索密码条目"
                    placeholder="搜索"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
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
                    aria-label="立即同步"
                    title="立即同步"
                    onClick={() => void handleMergeExternal()}
                  >
                    <RefreshIcon size={14} />
                  </button>
                )}
                {!isReadOnly && (
                  <button
                    type="button"
                    className="btn primary icon-only"
                    aria-label="新建条目"
                    title="新建条目"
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
                    aria-label="返回上一级"
                    onClick={() => openFolder(parentGroupUuid)}
                  >
                    <ArrowLeftIcon size={14} />
                  </button>
                  <span className="folder-bar-title">{currentGroup.name}</span>
                </div>
              )}

              <div className="entry-scroll">
                {currentChildFolders.length === 0 && visibleEntries.length === 0 ? (
                  <div className="empty-list">
                    <KeyIcon size={24} className="muted-ico" />
                    <span>{isSearching ? '没有匹配结果' : '当前文件夹为空'}</span>
                    {nav !== 'trash' && !isReadOnly && !isSearching && (
                      <button
                        type="button"
                        className="btn primary compact-btn"
                        onClick={openCreateForm}
                      >
                        <PlusIcon size={13} />
                        <span>新建条目</span>
                      </button>
                    )}
                  </div>
                ) : (
                  <>
                    {currentChildFolders.map((folder) => {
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
                    {visibleEntries.map((item) => {
                      const isAi = item.ai_policy.allow_run || item.ai_policy.allow_proxy;
                      return (
                        <button
                          key={item.uuid}
                          type="button"
                          className={`entry-item ${selectedUuid === item.uuid && editorMode === 'view' ? 'selected' : ''}`}
                          onClick={() => {
                            setSelectedUuid(item.uuid);
                            setEditorMode('view');
                          }}
                        >
                          <span className={`avatar ${isAi ? 'comp-agent' : 'comp-daily'}`}>
                            {(item.title[0] ?? 'K').toUpperCase()}
                          </span>
                          <span className="entry-text">
                            <span className="entry-title">{item.title}</span>
                            <span className="entry-sub">
                              {item.username || item.url || formatGroupPath(item.group_path)}
                            </span>
                            {isSearching && item.group_path && (
                              <span className="entry-sub">{formatGroupPath(item.group_path)}</span>
                            )}
                            {item.match_snippet && (
                              <span className="entry-snippet">{item.match_snippet}</span>
                            )}
                          </span>
                          {item.has_totp && <span className="dot-tag comp-daily">2FA</span>}
                          {isAi && <span className="dot-tag comp-agent">AI</span>}
                          {item.has_ssh_key && <span className="dot-tag comp-critical">SSH</span>}
                        </button>
                      );
                    })}
                  </>
                )}
              </div>
            </section>

            <section className="detail-column" aria-label="条目详情与编辑">
              {editorMode !== 'view' ? (
                <div className="detail-scroll">
                  <div className="detail-header">
                    <h2>{editorMode === 'edit' ? '编辑条目' : '新建条目'}</h2>
                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => setEditorMode('view')}
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        className="btn primary"
                        onClick={() => void handleSaveEntry()}
                      >
                        <CheckIcon size={14} />
                        <span>保存</span>
                      </button>
                    </div>
                  </div>

                  <div className="form-grid">
                    <div className="two-col">
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-title">
                          标题
                        </label>
                        <input
                          id="ed-title"
                          className="input"
                          placeholder="例如 GitHub / OpenAI"
                          value={form.title}
                          onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))}
                        />
                      </div>
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-group">
                          分组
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
                              {'　'.repeat(g.depth)}
                              {g.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-user">
                        账号
                      </label>
                      <input
                        id="ed-user"
                        className="input"
                        value={form.username}
                        onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-pass">
                        密码
                      </label>
                      <div className="input-row">
                        <input
                          id="ed-pass"
                          className="input mono"
                          type={showFormPassword ? 'text' : 'password'}
                          value={form.password}
                          onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                        />
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label={showFormPassword ? '隐藏密码' : '显示密码'}
                          onClick={() => setShowFormPassword((v) => !v)}
                        >
                          {showFormPassword ? <EyeOffIcon size={14} /> : <EyeIcon size={14} />}
                        </button>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => void handleGenerateIntoForm('password')}
                        >
                          随机密码
                        </button>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => void handleGenerateIntoForm('passphrase')}
                        >
                          词组
                        </button>
                      </div>
                    </div>

                    <div className="two-col">
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-url">
                          网址
                        </label>
                        <input
                          id="ed-url"
                          className="input mono"
                          placeholder="https://example.com"
                          value={form.url}
                          onChange={(e) => setForm((f) => ({ ...f, url: e.target.value }))}
                        />
                      </div>
                      <div className="field-group">
                        <label className="field-label" htmlFor="ed-totp">
                          动态验证码
                        </label>
                        <input
                          id="ed-totp"
                          className="input mono"
                          placeholder="密钥"
                          value={form.totpSecret}
                          onChange={(e) => setForm((f) => ({ ...f, totpSecret: e.target.value }))}
                        />
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-tags">
                        标签
                      </label>
                      <input
                        id="ed-tags"
                        className="input"
                        placeholder="逗号分隔"
                        value={form.tagsText}
                        onChange={(e) => setForm((f) => ({ ...f, tagsText: e.target.value }))}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="ed-notes">
                        备注
                      </label>
                      <textarea
                        id="ed-notes"
                        className="input area"
                        value={form.notes}
                        onChange={(e) => setForm((f) => ({ ...f, notes: e.target.value }))}
                      />
                    </div>

                    <div className="panel">
                      <div className="title-with-icon">
                        <BotIcon size={15} />
                        <h3>AI 授权</h3>
                      </div>
                      <div className="setting-list">
                        <div className="setting-row">
                          <span className="setting-title">允许 run 注入</span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.allowRun}
                            aria-label="允许 wirepass run"
                            className={`toggle-switch ${form.allowRun ? 'on' : ''}`}
                            onClick={() => setForm((f) => ({ ...f, allowRun: !f.allowRun }))}
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                        <div className="setting-row">
                          <span className="setting-title">允许 proxy 注入</span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.allowProxy}
                            aria-label="允许 wirepass proxy"
                            className={`toggle-switch ${form.allowProxy ? 'on' : ''}`}
                            onClick={() => setForm((f) => ({ ...f, allowProxy: !f.allowProxy }))}
                          >
                            <span className="toggle-knob" />
                          </button>
                        </div>
                        <div className="setting-row">
                          <span className="setting-title">调用前验证生物识别</span>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={form.requireBiometric}
                            aria-label="需要生物识别确认"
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
                              允许域名
                            </label>
                            <input
                              id="ed-hosts"
                              className="input mono"
                              placeholder="api.openai.com, api.github.com"
                              value={form.allowedHostsText}
                              onChange={(e) =>
                                setForm((f) => ({ ...f, allowedHostsText: e.target.value }))
                              }
                            />
                          </div>
                          <div className="field-group">
                            <label className="field-label" htmlFor="ed-header">
                              注入请求头
                            </label>
                            <input
                              id="ed-header"
                              className="input mono"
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
                          SSH 私钥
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
                                    notify('已导入 SSH 私钥');
                                  }
                                })
                                .catch((err) => {
                                  setError(typeof err === 'string' ? err : '读取私钥文件失败');
                                })
                            }
                          >
                            导入文件
                          </button>
                        )}
                      </div>
                      <textarea
                        id="ed-ssh"
                        className="input area mono"
                        placeholder={
                          editorMode === 'edit' && detail?.ssh_private_key_present
                            ? '留空保留现有 SSH 私钥'
                            : '-----BEGIN OPENSSH PRIVATE KEY-----'
                        }
                        value={form.sshPrivateKey}
                        onChange={(e) => setForm((f) => ({ ...f, sshPrivateKey: e.target.value }))}
                      />
                    </div>
                  </div>
                </div>
              ) : !detail ? (
                <div className="empty-detail">
                  <ShieldIcon size={32} className="muted-ico" />
                  <span>{isReadOnly ? '选择左侧条目' : '选择左侧条目，或新建一条'}</span>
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
                          {detail.tags.map((t) => (
                            <span key={t} className="badge">
                              {t}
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
                          onClick={() => void handleCopy(detail.password, '已复制密码', true)}
                        >
                          <CopyIcon size={14} />
                          <span>复制密码</span>
                        </button>
                      )}
                      {!isReadOnly && (
                        <>
                          <button
                            type="button"
                            className="btn ghost"
                            onClick={() => {
                              setForm(formFromDetail(detail));
                              setShowFormPassword(false);
                              setEditorMode('edit');
                            }}
                          >
                            编辑
                          </button>
                          <button
                            type="button"
                            className="btn danger-ghost icon-only"
                            aria-label={nav === 'trash' ? '永久删除条目' : '移入回收站'}
                            onClick={() => void handleDeleteEntry(detail.uuid, nav === 'trash')}
                          >
                            <TrashIcon size={14} />
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="field-card">
                    <div className="field-row">
                      <span className="kv-k">账号</span>
                      <span className="field-val mono">{detail.username || '—'}</span>
                      {detail.username && (
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => void handleCopy(detail.username, '已复制账号')}
                        >
                          <CopyIcon size={13} />
                        </button>
                      )}
                    </div>

                    <div className="field-row">
                      <span className="kv-k">密码</span>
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
                            aria-label={showPassword ? '隐藏密码' : '显示密码'}
                            onClick={() => setShowPassword((v) => !v)}
                          >
                            {showPassword ? <EyeOffIcon size={13} /> : <EyeIcon size={13} />}
                          </button>
                          <button
                            type="button"
                            className="btn ghost compact-btn"
                            aria-label="复制密码"
                            onClick={() => void handleCopy(detail.password, '已复制密码', true)}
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
                        <span className="kv-k">验证码</span>
                        <div className="totp-box">
                          <span className="totp-code mono">{formatTotpCode(liveTotp.code)}</span>
                          <span className="badge ok mono">{liveTotp.remaining}s</span>
                        </div>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          aria-label="复制动态验证码"
                          onClick={() => void handleCopy(liveTotp.code, '已复制 2FA 验证码', true)}
                        >
                          <CopyIcon size={13} />
                        </button>
                      </div>
                    )}

                    {detail.url && (
                      <div className="field-row">
                        <span className="kv-k">网址</span>
                        <span className="field-val mono">{detail.url}</span>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => void handleCopy(detail.url, '已复制网址')}
                        >
                          <CopyIcon size={13} />
                        </button>
                      </div>
                    )}

                    <div className="field-row">
                      <span className="kv-k">CLI 引用</span>
                      <span className="field-val mono">{detail.reference}</span>
                      <button
                        type="button"
                        className="btn ghost compact-btn"
                        onClick={() => void handleCopy(detail.reference, '已复制 CLI 引用')}
                      >
                        <CopyIcon size={13} />
                      </button>
                    </div>

                    {detail.ssh_private_key_present && (
                      <div className="field-row">
                        <span className="kv-k">SSH 密钥</span>
                        <span className="field-val">
                          <span className="badge warn">已配置代理签名</span>
                        </span>
                        <span />
                      </div>
                    )}

                    {detail.notes && (
                      <div className="field-row">
                        <span className="kv-k">备注</span>
                        <span className="field-val">{detail.notes}</span>
                        <span />
                      </div>
                    )}
                  </div>

                  {(detail.ai_policy.allow_run || detail.ai_policy.allow_proxy) && (
                    <div className="panel">
                      <div className="title-with-icon">
                        <BotIcon size={15} />
                        <h3>AI CLI 授权策略</h3>
                      </div>
                      <div className="pill-row">
                        {detail.ai_policy.allow_run && (
                          <span className="badge comp-agent">允许 wirepass run</span>
                        )}
                        {detail.ai_policy.allow_proxy && (
                          <span className="badge comp-agent">允许 wirepass proxy</span>
                        )}
                        {detail.ai_policy.require_biometric && (
                          <span className="badge warn">需生物识别确认</span>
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
                            onClick={() => void handleCopy(v, `已复制 ${k}`, true)}
                          >
                            <CopyIcon size={13} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  {detail.history.length > 0 && (
                    <div className="panel">
                      <div className="section-head">
                        <h3>历史版本 · {detail.history.length}</h3>
                        <button
                          type="button"
                          className="btn ghost compact-btn"
                          onClick={() => setShowHistory((v) => !v)}
                        >
                          {showHistory ? '收起' : '查看'}
                        </button>
                      </div>
                      {showHistory && (
                        <div className="history-list">
                          {[...detail.history].reverse().map((h, idx) => (
                            <div key={`${h.updated_at}-${idx}`} className="device-card">
                              <div className="entry-text">
                                <span className="entry-title">{h.title}</span>
                                <span className="entry-sub mono">
                                  {h.updated_at} · {h.username || '—'}
                                </span>
                              </div>
                              <button
                                type="button"
                                className="btn ghost compact-btn"
                                onClick={() => void handleCopy(h.password, '已复制历史密码', true)}
                              >
                                <CopyIcon size={13} />
                                <span>复制旧密码</span>
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="meta-footer mono">
                    <span>UUID: {detail.uuid}</span>
                    <span>更新: {detail.updated_at}</span>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}
      </main>

      {quickPickOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-label="快速搜索复制"
          onClick={() => setQuickPickOpen(false)}
        >
          <div className="modal-card quick-pick" onClick={(e) => e.stopPropagation()}>
            <div className="search-wrap lg">
              <SearchIcon size={15} className="search-ico" />
              <input
                className="search-input"
                autoFocus
                placeholder="搜索并按 Enter 复制密码…"
                value={quickPickQuery}
                onChange={(e) => setQuickPickQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && quickPickResults[0]) {
                    void handleQuickPickSelect(quickPickResults[0]);
                  }
                }}
              />
            </div>
            <div className="card-list">
              {quickPickResults.length === 0 ? (
                <div className="empty-box">未找到匹配的密码条目</div>
              ) : (
                quickPickResults.map((item) => (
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
                        {item.username || item.url || formatGroupPath(item.group_path)}
                      </span>
                      {item.match_snippet && (
                        <span className="entry-snippet">{item.match_snippet}</span>
                      )}
                    </span>
                    <CopyIcon size={14} />
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

    </div>

    <footer className="status-bar" aria-label="状态栏">
      <div className="status-left">
        <span className={`state-line ${status && !status.locked ? 'ok' : ''}`}>
          <span className="state-dot" />
          {dbPath ? basenameOf(dbPath) : 'WirePass'}
        </span>
        {isReadOnly && <span className="status-pill warn">只读</span>}
        {status && !status.locked && (
          <>
            <span className="status-sep" />
            <span>{counts.active} 项</span>
          </>
        )}
        {status && status.ssh_loaded_keys > 0 && (
          <>
            <span className="status-sep" />
            <span className="status-ssh">
              <span className="status-pill">SSH {status.ssh_loaded_keys}</span>
              <button
                type="button"
                className="clip-clear-btn"
                aria-label="清理 SSH 密钥"
                title="清理 SSH 密钥"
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
            新版本 v{updateInfo.latest_version}
          </button>
        )}
        {clipboardTimer && (
          <div className="clip-meter" aria-label="剪贴板清空倒计时">
            <span className="clip-label mono">剪贴板 {clipRemainSecs}s</span>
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
              aria-label="立即清空剪贴板"
              title="立即清空"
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
