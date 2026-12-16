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
import {
  BotIcon,
  CompassIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  GlobeIcon,
  KeyIcon,
  LayersIcon,
  ListIcon,
  LockIcon,
  PhoneIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  UploadIcon
} from './icons';
import {
  DEFAULT_SETTINGS,
  DesktopSettings,
  SettingsPage,
  formatShortcutDisplay,
  matchesShortcut
} from './settings';
import { EmergencyKitDto, SetupWizard } from './wizard';

type NavView =
  | 'all'
  | 'daily'
  | 'agent'
  | 'critical'
  | 'biometrics'
  | 'mobile'
  | 'import'
  | 'audit'
  | 'settings';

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
  suggested_dirs: string[];
  secret_key_path: string;
  has_local_secret_key: boolean;
  hostname: string;
  ssh_agent_socket?: string;
  settings?: DesktopSettings;
}

interface InitVaultResponse {
  daemon_url: string;
  token: string;
  vault_dir: string;
  secret_key_path: string;
  emergency_kit: EmergencyKitDto;
}

const COMPARTMENT_LABELS: Record<CompartmentId, string> = {
  daily: '日常网站',
  agent: 'AI 凭证',
  critical: '核心保密'
};

const ACTION_LABELS: Record<string, string> = {
  unlock: '解锁保险库',
  unlock_hardware: '指纹解锁',
  lock: '锁定保险库',
  entry_create: '新建条目',
  entry_read: '查看条目',
  entry_delete: '删除条目',
  critical_jit: '核心保密临时读取',
  browser_fill: '浏览器填充',
  browser_totp: '浏览器验证码',
  agent_run: 'AI 命令注入',
  agent_proxy: 'AI 代理请求',
  lease_grant: '签发 AI 租约',
  lease_revoke: '吊销 AI 租约',
  mobile_enroll: '授权手机设备',
  mobile_revoke: '吊销手机设备',
  bio_enroll: '绑定指纹设备',
  kdbx_import: '导入 KeePassXC',
  config_update: '更新安全设置'
};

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

function readInitialParams(): { url: string; token: string; forceWizard: boolean } {
  const params = new URLSearchParams(window.location.search);
  return {
    url: params.get('daemon') ?? 'http://127.0.0.1:47891',
    token: params.get('token') ?? '',
    forceWizard: params.get('wizard') === '1'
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

function slugifyHandle(title: string): string {
  const ascii = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return ascii || 'item';
}

function basenameOf(dir: string): string {
  const parts = dir.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] ?? dir;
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

function isVaultView(view: NavView): boolean {
  return view === 'all' || view === 'daily' || view === 'agent' || view === 'critical';
}

export function App() {
  const initial = useMemo(() => readInitialParams(), []);
  const tauri = (window as unknown as TauriInvokeWindow).__TAURI_INTERNALS__;

  const [daemonUrl, setDaemonUrl] = useState(initial.url);
  const [token, setToken] = useState(initial.token);
  const [nav, setNav] = useState<NavView>('all');
  const [agentSubView, setAgentSubView] = useState<'entries' | 'broker'>('entries');

  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [dailyEntries, setDailyEntries] = useState<EntryMeta[]>([]);
  const [agentEntries, setAgentEntries] = useState<EntryMeta[]>([]);
  const [criticalEntries, setCriticalEntries] = useState<EntryMeta[]>([]);
  const [criticalLoaded, setCriticalLoaded] = useState(false);

  const [selected, setSelected] = useState<[EntryMeta, EntryPayload] | null>(null);
  const [revealSecret, setRevealSecret] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [creating, setCreating] = useState(false);

  const [bioDevices, setBioDevices] = useState<DetectedBiometricDevice[]>([]);
  const [deviceSlots, setDeviceSlots] = useState<DeviceKeySlot[]>([]);
  const [hardwareSlots, setHardwareSlots] = useState<HardwareFactorSlot[]>([]);
  const [handles, setHandles] = useState<AgentHandleSummary[]>([]);
  const [leases, setLeases] = useState<AgentLease[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);

  const [search, setSearch] = useState('');
  const [quickPickOpen, setQuickPickOpen] = useState(false);
  const [quickPickQuery, setQuickPickQuery] = useState('');
  const [settings, setSettings] = useState<DesktopSettings>(DEFAULT_SETTINGS);

  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [masterPass, setMasterPass] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [hasLocalSecretKey, setHasLocalSecretKey] = useState(false);
  const [showSecretKeyInput, setShowSecretKeyInput] = useState(false);

  const [newComp, setNewComp] = useState<CompartmentId>('daily');
  const [newTitle, setNewTitle] = useState('');
  const [newHandle, setNewHandle] = useState('');
  const [handleTouched, setHandleTouched] = useState(false);
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [showNewPass, setShowNewPass] = useState(false);
  const [newUrl, setNewUrl] = useState('');
  const [newAllowedHost, setNewAllowedHost] = useState('');

  const [mobileJson, setMobileJson] = useState('');
  const [kdbxPass, setKdbxPass] = useState('');
  const [kdbxB64, setKdbxB64] = useState('');
  const [kdbxFileName, setKdbxFileName] = useState('');
  const [keyfileB64, setKeyfileB64] = useState('');
  const [keyfileName, setKeyfileName] = useState('');
  const [kdbxTarget, setKdbxTarget] = useState<CompartmentId>('daily');

  const [wizardOpen, setWizardOpen] = useState(initial.forceWizard);
  const [bootVaultDir, setBootVaultDir] = useState('');
  const [sshAgentSocket, setSshAgentSocket] = useState('');
  const [suggestedDirs, setSuggestedDirs] = useState<string[]>([]);
  const [defaultHostname, setDefaultHostname] = useState('my-mac');

  const showToast = useCallback((msg: string) => {
    setNotice(msg);
    setTimeout(() => {
      setNotice((curr) => (curr === msg ? null : curr));
    }, 2600);
  }, []);

  useEffect(() => {
    if (!token && tauri) {
      void tauri
        .invoke<BootstrapResponse>('bootstrap_desktop')
        .then((boot) => {
          setBootVaultDir(boot.vault_dir || boot.default_vault_dir);
          setSuggestedDirs(boot.suggested_dirs ?? []);
          setHasLocalSecretKey(boot.has_local_secret_key);
          setDefaultHostname(boot.hostname || 'my-mac');
          setSshAgentSocket(boot.ssh_agent_socket ?? '');
          if (boot.settings) {
            setSettings(boot.settings);
          }
          if (boot.mode === 'ready' && boot.token) {
            setDaemonUrl(boot.daemon_url);
            setToken(boot.token);
            setWizardOpen(false);
            if (boot.has_local_secret_key) {
              void tauri
                .invoke<string>('read_local_secret_key')
                .then((sk) => setSecretKey(sk))
                .catch(() => {});
            }
          } else {
            setWizardOpen(true);
          }
        })
        .catch(() => {});
    }
  }, [tauri, token]);

  const client = useMemo(() => new DaemonClient(daemonUrl, token), [daemonUrl, token]);

  const refreshAll = useCallback(async () => {
    if (!token) {
      return;
    }
    try {
      setErrorMsg(null);
      const st = await client.status();
      setStatus(st);
      if (typeof st.warm_ttl_secs === 'number') {
        setSettings((prev) =>
          prev.auto_lock_secs === st.warm_ttl_secs &&
          (typeof st.max_distinct_domains_in_window !== 'number' ||
            prev.max_domains_per_5s === st.max_distinct_domains_in_window)
            ? prev
            : {
                ...prev,
                auto_lock_secs: st.warm_ttl_secs ?? prev.auto_lock_secs,
                max_domains_per_5s: st.max_distinct_domains_in_window ?? prev.max_domains_per_5s
              }
        );
      }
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
        const [dailyList, agentList, handleList, leaseList] = await Promise.all([
          client.listEntries('daily'),
          client.listEntries('agent'),
          client.agentHandles(),
          client.agentLeases()
        ]);
        setDailyEntries(dailyList);
        setAgentEntries(agentList);
        setHandles(handleList);
        setLeases(leaseList);
      } else {
        setDailyEntries([]);
        setAgentEntries([]);
        setCriticalEntries([]);
        setCriticalLoaded(false);
        setSelected(null);
        setHandles([]);
        setLeases([]);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '无法连接本地安全服务');
    }
  }, [client, token]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const allQuickEntries = useMemo(
    () => [...dailyEntries, ...agentEntries],
    [dailyEntries, agentEntries]
  );

  const visibleEntries = useMemo(() => {
    let base: EntryMeta[] = [];
    if (nav === 'all') {
      base = allQuickEntries;
    } else if (nav === 'daily') {
      base = dailyEntries;
    } else if (nav === 'agent') {
      base = agentEntries;
    } else if (nav === 'critical') {
      base = criticalEntries;
    }
    const q = search.trim().toLowerCase();
    if (!q) {
      return base;
    }
    return base.filter(
      (e) => e.title.toLowerCase().includes(q) || e.handle.toLowerCase().includes(q)
    );
  }, [agentEntries, allQuickEntries, criticalEntries, dailyEntries, nav, search]);

  const quickPickMatches = useMemo(() => {
    const q = quickPickQuery.trim().toLowerCase();
    if (!q) {
      return allQuickEntries.slice(0, 8);
    }
    return allQuickEntries
      .filter((e) => e.title.toLowerCase().includes(q) || e.handle.toLowerCase().includes(q))
      .slice(0, 8);
  }, [allQuickEntries, quickPickQuery]);

  const activeMobileCount = useMemo(
    () => deviceSlots.filter((d) => !d.revoked).length,
    [deviceSlots]
  );

  async function handleCopyPlain(text: string | null, label = '已复制') {
    if (!text) {
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      setErrorMsg('复制失败');
    }
  }

  async function handleCopySecret(secret: string | null) {
    if (!secret) {
      return;
    }
    const clearSecs = settings.clipboard_clear_secs;
    try {
      await client.copyConcealed(secret, clearSecs);
      showToast(`已复制密码 · ${clearSecs} 秒后自动清除`);
    } catch {
      await navigator.clipboard.writeText(secret);
      showToast('已复制密码');
    }
  }

  async function handleUnlock() {
    if (!masterPass) {
      setErrorMsg('请输入主密码');
      return;
    }
    if (!secretKey.trim()) {
      setShowSecretKeyInput(true);
      setErrorMsg('请输入离线安全密钥 (WP-...)');
      return;
    }
    try {
      setErrorMsg(null);
      await client.unlock(masterPass, secretKey.trim());
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '解锁失败，请检查主密码或离线密钥');
    }
  }

  const handleLock = useCallback(async () => {
    try {
      await client.lock();
      setSelected(null);
      setCreating(false);
      setRevealSecret(false);
      setConfirmDelete(false);
      setMasterPass('');
      setCriticalEntries([]);
      setCriticalLoaded(false);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '锁定失败');
    }
  }, [client, refreshAll]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.target instanceof HTMLElement && e.target.classList.contains('shortcut-recorder')) {
        return;
      }
      if (matchesShortcut(e, 'CommandOrControl+,')) {
        e.preventDefault();
        setWizardOpen(false);
        setNav('settings');
      } else if (!wizardOpen && matchesShortcut(e, settings.quick_pick_shortcut)) {
        e.preventDefault();
        setQuickPickOpen((prev) => !prev);
      } else if (
        !wizardOpen &&
        status &&
        !status.locked &&
        matchesShortcut(e, settings.new_entry_shortcut)
      ) {
        e.preventDefault();
        startCreateEntry();
      } else if (
        !wizardOpen &&
        status &&
        !status.locked &&
        matchesShortcut(e, settings.lock_shortcut)
      ) {
        e.preventDefault();
        void handleLock();
      } else if (e.key === 'Escape') {
        setQuickPickOpen(false);
      }
    }
    function onSummon() {
      setWizardOpen(false);
      if (status && !status.locked) {
        setQuickPickOpen(true);
      } else {
        setNav('all');
      }
    }
    function onOpenSettings() {
      setWizardOpen(false);
      setNav('settings');
    }
    function onQuickPickEvent() {
      setWizardOpen(false);
      setQuickPickOpen((prev) => !prev);
    }
    function onNewEntryEvent() {
      setWizardOpen(false);
      if (status && !status.locked) {
        startCreateEntry();
      }
    }
    function onLockEvent() {
      if (status && !status.locked) {
        void handleLock();
      }
    }
    function onStateChanged() {
      void refreshAll();
    }
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('wirepass-summon', onSummon);
    window.addEventListener('wirepass-open-settings', onOpenSettings);
    window.addEventListener('wirepass-quick-pick', onQuickPickEvent);
    window.addEventListener('wirepass-new-entry', onNewEntryEvent);
    window.addEventListener('wirepass-lock', onLockEvent);
    window.addEventListener('wirepass-state-changed', onStateChanged);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('wirepass-summon', onSummon);
      window.removeEventListener('wirepass-open-settings', onOpenSettings);
      window.removeEventListener('wirepass-quick-pick', onQuickPickEvent);
      window.removeEventListener('wirepass-new-entry', onNewEntryEvent);
      window.removeEventListener('wirepass-lock', onLockEvent);
      window.removeEventListener('wirepass-state-changed', onStateChanged);
    };
  }, [
    handleLock,
    nav,
    refreshAll,
    settings.lock_shortcut,
    settings.new_entry_shortcut,
    settings.quick_pick_shortcut,
    status,
    wizardOpen
  ]);

  async function handleSaveSettings(next: DesktopSettings) {
    try {
      setErrorMsg(null);
      if (tauri) {
        const saved = await tauri.invoke<DesktopSettings>('save_desktop_settings', {
          settings: next
        });
        setSettings(saved);
      } else {
        setSettings(next);
      }
      if (token) {
        await client.updateConfig({
          warm_ttl_secs: next.auto_lock_secs,
          max_distinct_domains_in_window: next.max_domains_per_5s
        });
      }
      showToast('设置已保存并生效');
    } catch (err) {
      setErrorMsg(typeof err === 'string' ? err : err instanceof Error ? err.message : '保存设置失败');
    }
  }

  async function handleResetCircuit() {
    if (!token) {
      return;
    }
    try {
      setErrorMsg(null);
      await client.updateConfig({ reset_circuit: true });
      await refreshAll();
      showToast('已解除防收割熔断状态');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '解除熔断失败');
    }
  }

  async function handlePreviewPassword(
    mode: 'password' | 'passphrase',
    s: DesktopSettings
  ): Promise<string> {
    try {
      const res = await client.generatePassword(mode, {
        length: s.gen_password_length,
        symbols: s.gen_include_symbols,
        words: s.gen_passphrase_words,
        separator: s.gen_passphrase_separator
      });
      return res.value;
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '生成预览失败');
      return '';
    }
  }

  async function handleLoadCriticalIndex() {
    if (!masterPass) {
      setErrorMsg('请输入主密码以验证核心保密区');
      return;
    }
    try {
      setErrorMsg(null);
      const list = await client.listCriticalJit(masterPass, secretKey.trim());
      setCriticalEntries(list);
      setCriticalLoaded(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '核心保密区验证失败');
    }
  }

  async function handleSelectEntry(meta: EntryMeta) {
    try {
      setErrorMsg(null);
      setCreating(false);
      setRevealSecret(false);
      setConfirmDelete(false);
      const detail =
        meta.compartment === 'critical'
          ? await client.getCriticalJit(meta.id, masterPass, secretKey.trim())
          : await client.getEntry(meta.compartment, meta.id);
      setSelected(detail);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '读取条目失败');
    }
  }

  function startCreateEntry(preferred?: CompartmentId) {
    const target: CompartmentId =
      preferred ?? (nav === 'agent' ? 'agent' : nav === 'critical' ? 'critical' : 'daily');
    setNewComp(target);
    setNewTitle('');
    setNewHandle('');
    setHandleTouched(false);
    setNewUser('');
    setNewPass('');
    setShowNewPass(false);
    setNewUrl('');
    setNewAllowedHost('');
    setSelected(null);
    setConfirmDelete(false);
    setCreating(true);
    if (!isVaultView(nav)) {
      setNav(target);
    } else if (nav === 'agent') {
      setAgentSubView('entries');
    }
  }

  async function handleGenPass(mode: 'password' | 'passphrase') {
    try {
      const res = await client.generatePassword(mode, {
        length: settings.gen_password_length,
        symbols: settings.gen_include_symbols,
        words: settings.gen_passphrase_words,
        separator: settings.gen_passphrase_separator
      });
      setNewPass(res.value);
      setShowNewPass(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '密码生成失败');
    }
  }

  async function handleAddEntry() {
    if (!newTitle.trim()) {
      setErrorMsg('请填写条目标题');
      return;
    }
    const finalHandle =
      newHandle.trim() || `vault://${newComp}/${slugifyHandle(newTitle.trim())}`;
    try {
      setErrorMsg(null);
      const created = await client.createEntry({
        compartment: newComp,
        kind: newComp === 'agent' ? 'api_token' : 'login',
        title: newTitle.trim(),
        handle: finalHandle,
        tags: [],
        tier: newComp === 'critical' ? 'hardware_only' : 'standard',
        username: newUser.trim() || null,
        password: newPass || null,
        totp_secret: null,
        urls: newUrl.trim() ? [newUrl.trim()] : [],
        notes: null,
        ai_policy: {
          allow_run_inject: newComp === 'agent',
          allow_proxy_inject: newComp === 'agent' && newAllowedHost.trim().length > 0,
          allow_plaintext_read: false,
          allowed_hosts: newAllowedHost.trim() ? [newAllowedHost.trim()] : [],
          inject_header: newAllowedHost.trim() ? 'Authorization: Bearer {{secret}}' : null,
          allowed_commands: []
        }
      });
      setCreating(false);
      showToast(`已保存「${created.title}」`);
      await refreshAll();
      if (newComp !== 'critical') {
        await handleSelectEntry(created);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '保存失败');
    }
  }

  async function handleDeleteSelected() {
    if (!selected) {
      return;
    }
    try {
      const title = selected[0].title;
      await client.deleteEntry(selected[0].compartment, selected[0].id);
      setSelected(null);
      setConfirmDelete(false);
      showToast(`已删除「${title}」`);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '删除失败');
    }
  }

  async function handleQuickPickCopy(meta: EntryMeta) {
    try {
      const [, payload] = await client.getEntry(meta.compartment, meta.id);
      await handleCopySecret(payload.password);
      setQuickPickOpen(false);
      setQuickPickQuery('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '复制失败');
    }
  }

  async function handleEnrollMobile() {
    if (!mobileJson.trim()) {
      setErrorMsg('请粘贴手机配对二维码 JSON');
      return;
    }
    try {
      setErrorMsg(null);
      const parsed = JSON.parse(mobileJson) as Record<string, unknown>;
      await client.enrollMobile(masterPass, secretKey.trim(), parsed);
      setMobileJson('');
      showToast('已授权手机设备（仅日常网站区）');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '手机授权失败');
    }
  }

  async function handleRevokeMobile(deviceId: string) {
    try {
      setErrorMsg(null);
      await client.revokeMobile(deviceId, masterPass, secretKey.trim());
      showToast('已吊销设备并轮换日常区密钥');
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '吊销失败');
    }
  }

  async function handleImportKdbx() {
    if (!kdbxB64 || !kdbxPass) {
      setErrorMsg('请选择 .kdbx 文件并输入密码');
      return;
    }
    try {
      setErrorMsg(null);
      const res = await client.importKdbx(
        kdbxB64,
        kdbxPass,
        kdbxTarget,
        keyfileB64 || undefined
      );
      showToast(`已导入 ${res.imported} 条密码至${COMPARTMENT_LABELS[kdbxTarget]}`);
      setKdbxPass('');
      setKdbxB64('');
      setKdbxFileName('');
      setKeyfileB64('');
      setKeyfileName('');
      await refreshAll();
      setNav(kdbxTarget);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'KeePassXC 导入失败');
    }
  }

  async function handlePickDirectory(): Promise<string | null> {
    if (!tauri) {
      return null;
    }
    try {
      return await tauri.invoke<string | null>('pick_directory');
    } catch {
      return null;
    }
  }

  async function handleWizardCreateVault(
    vaultDir: string,
    pw: string,
    deviceLabel: string
  ): Promise<EmergencyKitDto> {
    if (!tauri) {
      throw new Error('请在 WirePass 桌面应用中创建保险库');
    }
    const res = await tauri.invoke<InitVaultResponse>('init_and_start_vault', {
      vaultDir,
      masterPassword: pw,
      deviceLabel
    });
    setDaemonUrl(res.daemon_url);
    setToken(res.token);
    setBootVaultDir(res.vault_dir);
    setSecretKey(res.emergency_kit.secret_key_formatted);
    setHasLocalSecretKey(true);
    return res.emergency_kit;
  }

  async function handleWizardOpenVault(vaultDir: string, sk: string): Promise<void> {
    if (!tauri) {
      throw new Error('请在 WirePass 桌面应用中打开保险库');
    }
    const res = await tauri.invoke<BootstrapResponse>('open_and_start_vault', {
      vaultDir,
      secretKey: sk || null
    });
    setDaemonUrl(res.daemon_url);
    setToken(res.token);
    setBootVaultDir(res.vault_dir);
    setHasLocalSecretKey(res.has_local_secret_key);
    setSshAgentSocket(res.ssh_agent_socket ?? '');
    if (res.settings) {
      setSettings(res.settings);
    }
    if (sk) {
      setSecretKey(sk);
    } else if (res.has_local_secret_key) {
      const localSk = await tauri.invoke<string>('read_local_secret_key').catch(() => '');
      if (localSk) {
        setSecretKey(localSk);
      }
    }
  }

  function handleSelectNav(next: NavView) {
    setNav(next);
    setErrorMsg(null);
    if (next !== 'critical') {
      setCriticalEntries([]);
      setCriticalLoaded(false);
    }
    if (next === 'agent') {
      setAgentSubView('entries');
    }
    setCreating(false);
    setConfirmDelete(false);
    if (!isVaultView(next)) {
      setSelected(null);
    }
  }

  const vaultName = basenameOf(status?.vault_dir || bootVaultDir || 'WirePass');

  if (wizardOpen) {
    return (
      <>
        <SetupWizard
          canDismiss={Boolean(token)}
          hasLocalSecretKey={hasLocalSecretKey}
          initialVaultDir={status?.vault_dir || bootVaultDir || suggestedDirs[0] || ''}
          suggestedDirs={suggestedDirs}
          defaultDeviceLabel={defaultHostname}
          bioDevices={bioDevices}
          isTauri={Boolean(tauri)}
          onPickDirectory={handlePickDirectory}
          onCreateVault={handleWizardCreateVault}
          onOpenVault={handleWizardOpenVault}
          onRescanBio={refreshAll}
          onCopyText={handleCopyPlain}
          onFinish={(openImport) => {
            setWizardOpen(false);
            if (openImport) {
              setNav('import');
            }
            void refreshAll();
          }}
        />
        {notice && (
          <div className="toast" role="status">
            {notice}
          </div>
        )}
      </>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="主导航">
        <div className="sidebar-brand">
          <span className="brand-badge">
            <ShieldIcon size={17} />
          </span>
          <div className="brand-copy">
            <span className="brand-name">WirePass</span>
            <span className={`state-line ${status && !status.locked ? 'ok' : 'locked'}`}>
              <span className="state-dot" />
              {status ? (status.locked ? '已锁定' : '已解锁') : '未连接'}
            </span>
          </div>
        </div>

        <nav className="nav-groups">
          <div className="nav-group" aria-label="保险库分类">
            <button
              type="button"
              className={`nav-item ${nav === 'all' ? 'active' : ''}`}
              aria-current={nav === 'all' ? 'page' : undefined}
              onClick={() => handleSelectNav('all')}
            >
              <LayersIcon size={15} />
              <span className="nav-label">全部密码</span>
              {!status?.locked && <span className="nav-count">{allQuickEntries.length}</span>}
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'daily' ? 'active' : ''}`}
              aria-current={nav === 'daily' ? 'page' : undefined}
              onClick={() => handleSelectNav('daily')}
            >
              <GlobeIcon size={15} className="tint-daily" />
              <span className="nav-label">日常网站</span>
              {!status?.locked && <span className="nav-count">{dailyEntries.length}</span>}
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'agent' ? 'active' : ''}`}
              aria-current={nav === 'agent' ? 'page' : undefined}
              onClick={() => handleSelectNav('agent')}
            >
              <BotIcon size={15} className="tint-agent" />
              <span className="nav-label">AI 凭证</span>
              {!status?.locked && <span className="nav-count">{agentEntries.length}</span>}
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'critical' ? 'active' : ''}`}
              aria-current={nav === 'critical' ? 'page' : undefined}
              onClick={() => handleSelectNav('critical')}
            >
              <LockIcon size={15} className="tint-critical" />
              <span className="nav-label">核心保密</span>
            </button>
          </div>

          <div className="nav-divider" />

          <div className="nav-group" aria-label="设备与工具">
            <button
              type="button"
              className={`nav-item ${nav === 'biometrics' ? 'active' : ''}`}
              aria-current={nav === 'biometrics' ? 'page' : undefined}
              onClick={() => handleSelectNav('biometrics')}
            >
              <FingerprintIcon size={15} />
              <span className="nav-label">指纹设备</span>
              <span className="nav-count">{bioDevices.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'mobile' ? 'active' : ''}`}
              aria-current={nav === 'mobile' ? 'page' : undefined}
              onClick={() => handleSelectNav('mobile')}
            >
              <PhoneIcon size={15} />
              <span className="nav-label">手机配对</span>
              <span className="nav-count">{activeMobileCount}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'import' ? 'active' : ''}`}
              aria-current={nav === 'import' ? 'page' : undefined}
              onClick={() => handleSelectNav('import')}
            >
              <UploadIcon size={15} />
              <span className="nav-label">迁移导入</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'audit' ? 'active' : ''}`}
              aria-current={nav === 'audit' ? 'page' : undefined}
              onClick={() => handleSelectNav('audit')}
            >
              <ListIcon size={15} />
              <span className="nav-label">安全日志</span>
              <span className="nav-count">{audit.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${nav === 'settings' ? 'active' : ''}`}
              aria-current={nav === 'settings' ? 'page' : undefined}
              onClick={() => handleSelectNav('settings')}
            >
              <SettingsIcon size={15} />
              <span className="nav-label">设置</span>
            </button>
          </div>
        </nav>

        <footer className="sidebar-footer">
          {status && !status.locked && (
            <button
              type="button"
              className="foot-btn danger"
              onClick={() => void handleLock()}
              title="立即锁定保险库"
            >
              <LockIcon size={14} />
              <span>锁定</span>
            </button>
          )}
          <button
            type="button"
            className="foot-btn"
            onClick={() => setWizardOpen(true)}
            title="打开初始化向导"
          >
            <CompassIcon size={14} />
            <span>向导</span>
          </button>
        </footer>
      </aside>

      <main className="main-stage">
        {status?.circuit_tripped && (
          <div className="banner danger" role="alert">
            检测到异常批量查询，已自动触发熔断并锁定保险库
          </div>
        )}
        {errorMsg && (
          <div className="banner alert" role="alert">
            <span>{errorMsg}</span>
            <button type="button" className="banner-close" onClick={() => setErrorMsg(null)}>
              ×
            </button>
          </div>
        )}

        {!token && nav !== 'settings' && (
          <div className="center-stage">
            <section className="unlock-box">
              <div className="unlock-icon">
                <ShieldIcon size={24} />
              </div>
              <h2>尚未连接保险库</h2>
              <div className="pill-row">
                <button type="button" className="btn primary" onClick={() => setWizardOpen(true)}>
                  打开设置向导
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => handleSelectNav('settings')}
                >
                  打开设置
                </button>
              </div>
            </section>
          </div>
        )}

        {token && status?.locked && isVaultView(nav) && (
          <div className="center-stage">
            <section className="unlock-box" aria-label="解锁保险库">
              <div className="unlock-icon">
                <LockIcon size={22} />
              </div>
              <h2>解锁 {vaultName}</h2>
              <div className="form-grid full">
                <input
                  className="input"
                  type="password"
                  autoFocus
                  placeholder="输入主密码"
                  value={masterPass}
                  onChange={(e) => setMasterPass(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      void handleUnlock();
                    }
                  }}
                  aria-label="主密码"
                />
                {(!hasLocalSecretKey || showSecretKeyInput) && (
                  <input
                    className="input mono"
                    type="password"
                    placeholder="离线安全密钥 (WP-XXXXX-...)"
                    value={secretKey}
                    onChange={(e) => setSecretKey(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        void handleUnlock();
                      }
                    }}
                    aria-label="离线安全密钥"
                  />
                )}
                {hasLocalSecretKey && !showSecretKeyInput && (
                  <div className="secret-status-row">
                    <span className="badge ok">已自动载入本机离线密钥</span>
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => setShowSecretKeyInput(true)}
                    >
                      更改密钥
                    </button>
                  </div>
                )}
                <button
                  type="button"
                  className="btn primary full"
                  onClick={() => void handleUnlock()}
                >
                  解锁保险库
                </button>
              </div>
            </section>
          </div>
        )}

        {token && status && !status.locked && isVaultView(nav) && (
          <div className="vault-columns">
            <section className="list-column" aria-label="密码列表">
              <div className="list-toolbar">
                <div className="search-wrap">
                  <SearchIcon size={14} className="search-ico" />
                  <input
                    className="search-input"
                    placeholder="搜索..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    aria-label="搜索密码"
                  />
                  <button
                    type="button"
                    className="kbd-chip"
                    onClick={() => setQuickPickOpen(true)}
                    aria-label="快速复制"
                  >
                    {formatShortcutDisplay(settings.quick_pick_shortcut)}
                  </button>
                </div>
                <button
                  type="button"
                  className="btn primary icon-only"
                  aria-label="新建密码"
                  title="新建密码"
                  onClick={() => startCreateEntry()}
                >
                  <PlusIcon size={16} />
                </button>
              </div>

              {nav === 'agent' && (
                <div className="sub-switch" role="tablist" aria-label="AI 视图切换">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={agentSubView === 'entries'}
                    className={`sub-tab ${agentSubView === 'entries' ? 'active' : ''}`}
                    onClick={() => setAgentSubView('entries')}
                  >
                    凭证 ({agentEntries.length})
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={agentSubView === 'broker'}
                    className={`sub-tab ${agentSubView === 'broker' ? 'active' : ''}`}
                    onClick={() => setAgentSubView('broker')}
                  >
                    租约与 MCP ({leases.length})
                  </button>
                </div>
              )}

              {nav === 'critical' && !criticalLoaded && (
                <div className="critical-gate">
                  <input
                    className="input"
                    type="password"
                    placeholder="主密码临时验证"
                    value={masterPass}
                    onChange={(e) => setMasterPass(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        void handleLoadCriticalIndex();
                      }
                    }}
                    aria-label="验证核心保密区的主密码"
                  />
                  <button
                    type="button"
                    className="btn primary full"
                    onClick={() => void handleLoadCriticalIndex()}
                  >
                    临时验证查看
                  </button>
                </div>
              )}

              {!(nav === 'agent' && agentSubView === 'broker') && (
                <div className="entry-scroll">
                  {visibleEntries.length === 0 ? (
                    <div className="empty-list">
                      <KeyIcon size={24} className="muted-ico" />
                      <span>暂无密码条目</span>
                      <div className="pill-row">
                        <button
                          type="button"
                          className="btn primary"
                          onClick={() => startCreateEntry()}
                        >
                          新建密码
                        </button>
                        {(nav === 'all' || nav === 'daily') && (
                          <button
                            type="button"
                            className="btn ghost"
                            onClick={() => handleSelectNav('import')}
                          >
                            导入 KDBX
                          </button>
                        )}
                      </div>
                    </div>
                  ) : (
                    visibleEntries.map((item) => {
                      const active = selected?.[0].id === item.id;
                      const initialChar = item.title.slice(0, 1).toUpperCase();
                      return (
                        <button
                          key={item.id}
                          type="button"
                          className={`entry-item ${active ? 'selected' : ''}`}
                          onClick={() => void handleSelectEntry(item)}
                        >
                          <span className={`avatar comp-${item.compartment}`}>{initialChar}</span>
                          <div className="entry-text">
                            <span className="entry-title">{item.title}</span>
                            <span className="entry-sub mono">{item.handle}</span>
                          </div>
                          {nav === 'all' && (
                            <span className={`dot-tag comp-${item.compartment}`}>
                              {item.compartment === 'agent' ? 'AI' : '日常'}
                            </span>
                          )}
                        </button>
                      );
                    })
                  )}
                </div>
              )}
            </section>

            <section className="detail-column" aria-label="条目详情">
              {nav === 'agent' && agentSubView === 'broker' ? (
                <div className="broker-pane">
                  <div className="section-head">
                    <h2>AI 代理租约与 MCP 配置</h2>
                    <button type="button" className="btn ghost" onClick={() => void refreshAll()}>
                      <RefreshIcon size={14} />
                      <span>刷新</span>
                    </button>
                  </div>

                  <div className="panel">
                    <div className="section-head">
                      <h3>活跃授权租约</h3>
                      <span className="badge">{leases.length}</span>
                    </div>
                    <div className="card-list">
                      {leases.length === 0 ? (
                        <div className="empty-box">当前无活跃 AI 租约</div>
                      ) : (
                        leases.map((lease) => (
                          <div key={lease.lease_id} className="device-card">
                            <div>
                              <div className="entry-title">{lease.caller}</div>
                              <div className="entry-sub mono">
                                {lease.allowed_handles.join(', ')} · 剩余 {lease.remaining_uses} 次
                              </div>
                            </div>
                            <button
                              type="button"
                              className="btn danger-ghost"
                              onClick={() =>
                                void client.revokeLease(lease.lease_id).then(refreshAll)
                              }
                            >
                              吊销
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="panel">
                    <div className="section-head">
                      <h3>已暴露句柄</h3>
                      <span className="badge">{handles.length}</span>
                    </div>
                    <div className="card-list">
                      {handles.length === 0 ? (
                        <div className="empty-box">尚未在「AI 凭证」中创建条目</div>
                      ) : (
                        handles.map((h) => (
                          <div key={h.handle} className="device-card">
                            <div>
                              <div className="entry-title">{h.title}</div>
                              <div className="entry-sub mono">{h.handle}</div>
                            </div>
                            <div className="pill-row">
                              {h.allow_run_inject && <span className="badge">命令注入</span>}
                              {h.allow_proxy_inject && <span className="badge ok">代理注入</span>}
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="panel">
                    <div className="section-head">
                      <h3>MCP 客户端配置</h3>
                      <button
                        type="button"
                        className="btn ghost"
                        onClick={() => void handleCopyPlain(MCP_SNIPPET, '已复制 MCP 配置')}
                      >
                        <CopyIcon size={14} />
                        <span>复制</span>
                      </button>
                    </div>
                    <pre className="code-box mono">{MCP_SNIPPET}</pre>
                  </div>
                </div>
              ) : creating ? (
                <div className="detail-scroll">
                  <div className="detail-header">
                    <h2>新建密码条目</h2>
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() => setCreating(false)}
                    >
                      取消
                    </button>
                  </div>

                  <div className="comp-picker" role="radiogroup" aria-label="目标分区">
                    {(['daily', 'agent', 'critical'] as const).map((c) => (
                      <button
                        key={c}
                        type="button"
                        className={`seg-btn ${newComp === c ? 'active' : ''} comp-${c}`}
                        onClick={() => {
                          setNewComp(c);
                          if (!handleTouched && newTitle.trim()) {
                            setNewHandle(`vault://${c}/${slugifyHandle(newTitle.trim())}`);
                          }
                        }}
                      >
                        {COMPARTMENT_LABELS[c]}
                      </button>
                    ))}
                  </div>

                  <div className="form-grid">
                    <div className="field-group">
                      <label className="field-label" htmlFor="new-title">
                        标题
                      </label>
                      <input
                        id="new-title"
                        className="input"
                        autoFocus
                        placeholder="如 GitHub、OpenAI API"
                        value={newTitle}
                        onChange={(e) => {
                          const nextTitle = e.target.value;
                          setNewTitle(nextTitle);
                          if (!handleTouched) {
                            setNewHandle(
                              nextTitle.trim()
                                ? `vault://${newComp}/${slugifyHandle(nextTitle)}`
                                : ''
                            );
                          }
                        }}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="new-user">
                        账号 / 用户名
                      </label>
                      <input
                        id="new-user"
                        className="input"
                        placeholder="邮箱或用户名"
                        value={newUser}
                        onChange={(e) => setNewUser(e.target.value)}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="new-pass">
                        密码 / Token
                      </label>
                      <div className="input-row">
                        <input
                          id="new-pass"
                          className="input mono"
                          type={showNewPass ? 'text' : 'password'}
                          placeholder="输入或点击右侧生成"
                          value={newPass}
                          onChange={(e) => setNewPass(e.target.value)}
                        />
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label={showNewPass ? '隐藏密码' : '显示密码'}
                          onClick={() => setShowNewPass((v) => !v)}
                        >
                          {showNewPass ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                        </button>
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => void handleGenPass('password')}
                        >
                          随机密码
                        </button>
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => void handleGenPass('passphrase')}
                        >
                          词组
                        </button>
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label" htmlFor="new-url">
                        网站地址
                      </label>
                      <input
                        id="new-url"
                        className="input mono"
                        placeholder="https://example.com"
                        value={newUrl}
                        onChange={(e) => setNewUrl(e.target.value)}
                      />
                    </div>

                    {newComp === 'agent' && (
                      <div className="field-group">
                        <label className="field-label" htmlFor="new-host">
                          AI 代理白名单域名
                        </label>
                        <input
                          id="new-host"
                          className="input mono"
                          placeholder="如 api.github.com"
                          value={newAllowedHost}
                          onChange={(e) => setNewAllowedHost(e.target.value)}
                        />
                      </div>
                    )}

                    <div className="field-group">
                      <label className="field-label" htmlFor="new-handle">
                        引用标识
                      </label>
                      <input
                        id="new-handle"
                        className="input mono"
                        placeholder={`vault://${newComp}/name`}
                        value={newHandle}
                        onChange={(e) => {
                          setHandleTouched(true);
                          setNewHandle(e.target.value);
                        }}
                      />
                    </div>

                    <div className="form-actions">
                      <button
                        type="button"
                        className="btn primary"
                        onClick={() => void handleAddEntry()}
                      >
                        保存条目
                      </button>
                    </div>
                  </div>
                </div>
              ) : selected ? (
                <div className="detail-scroll">
                  <div className="detail-header">
                    <div className="detail-title-group">
                      <span className={`avatar lg comp-${selected[0].compartment}`}>
                        {selected[0].title.slice(0, 1).toUpperCase()}
                      </span>
                      <div>
                        <h2>{selected[0].title}</h2>
                        <div className="pill-row">
                          <span className={`badge comp-${selected[0].compartment}`}>
                            {COMPARTMENT_LABELS[selected[0].compartment]}
                          </span>
                          {selected[0].tier === 'hardware_only' && (
                            <span className="badge warn">硬件验证</span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="pill-row">
                      <button
                        type="button"
                        className="btn primary"
                        onClick={() => void handleCopySecret(selected[1].password)}
                      >
                        <CopyIcon size={14} />
                        <span>复制密码</span>
                      </button>
                      {confirmDelete ? (
                        <>
                          <button
                            type="button"
                            className="btn danger-solid"
                            onClick={() => void handleDeleteSelected()}
                          >
                            确认删除
                          </button>
                          <button
                            type="button"
                            className="btn ghost"
                            onClick={() => setConfirmDelete(false)}
                          >
                            取消
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn danger-ghost icon-only"
                          aria-label="删除条目"
                          title="删除条目"
                          onClick={() => setConfirmDelete(true)}
                        >
                          <TrashIcon size={14} />
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="field-card">
                    <div className="field-row">
                      <span className="kv-k">账号</span>
                      <span className="mono field-val">{selected[1].username ?? '—'}</span>
                      {selected[1].username && (
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label="复制账号"
                          onClick={() => void handleCopyPlain(selected[1].username, '已复制账号')}
                        >
                          <CopyIcon size={14} />
                        </button>
                      )}
                    </div>

                    <div className="field-row">
                      <span className="kv-k">密码</span>
                      <span className="mono field-val secret-pill">
                        {selected[1].password
                          ? revealSecret
                            ? selected[1].password
                            : '••••••••••••'
                          : '—'}
                      </span>
                      {selected[1].password && (
                        <div className="pill-row">
                          <button
                            type="button"
                            className="btn ghost icon-only"
                            aria-label={revealSecret ? '隐藏密码' : '显示密码'}
                            onClick={() => setRevealSecret((v) => !v)}
                          >
                            {revealSecret ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                          </button>
                          <button
                            type="button"
                            className="btn ghost icon-only"
                            aria-label="复制密码"
                            onClick={() => void handleCopySecret(selected[1].password)}
                          >
                            <CopyIcon size={14} />
                          </button>
                        </div>
                      )}
                    </div>

                    {selected[1].totp_secret && (
                      <div className="field-row">
                        <span className="kv-k">动态码密钥</span>
                        <span className="mono field-val secret-pill">
                          {revealSecret ? selected[1].totp_secret : '••••••••'}
                        </span>
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label="复制动态码密钥"
                          onClick={() => void handleCopySecret(selected[1].totp_secret)}
                        >
                          <CopyIcon size={14} />
                        </button>
                      </div>
                    )}

                    {selected[1].urls.length > 0 && (
                      <div className="field-row">
                        <span className="kv-k">网址</span>
                        <span className="mono field-val">{selected[1].urls.join(', ')}</span>
                        <button
                          type="button"
                          className="btn ghost icon-only"
                          aria-label="复制网址"
                          onClick={() =>
                            void handleCopyPlain(selected[1].urls[0] ?? null, '已复制网址')
                          }
                        >
                          <CopyIcon size={14} />
                        </button>
                      </div>
                    )}

                    <div className="field-row">
                      <span className="kv-k">引用句柄</span>
                      <span className="mono field-val">{selected[0].handle}</span>
                      <button
                        type="button"
                        className="btn ghost icon-only"
                        aria-label="复制引用句柄"
                        onClick={() => void handleCopyPlain(selected[0].handle, '已复制句柄')}
                      >
                        <CopyIcon size={14} />
                      </button>
                    </div>

                    {selected[0].compartment === 'agent' && (
                      <div className="field-row">
                        <span className="kv-k">AI 策略</span>
                        <div className="pill-row field-val">
                          {selected[1].ai_policy.allow_run_inject && (
                            <span className="badge">命令注入</span>
                          )}
                          {selected[1].ai_policy.allow_proxy_inject && (
                            <span className="badge ok">代理注入</span>
                          )}
                          {selected[1].ai_policy.allowed_hosts.map((host) => (
                            <span key={host} className="badge mono">
                              {host}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {selected[1].notes && (
                      <div className="field-row">
                        <span className="kv-k">备注</span>
                        <span className="field-val">{selected[1].notes}</span>
                      </div>
                    )}
                  </div>

                  <div className="meta-footer mono">
                    <span>版本 r{selected[0].revision}</span>
                    <span>更新于 {selected[0].updated_at}</span>
                  </div>
                </div>
              ) : (
                <div className="empty-detail">
                  <ShieldIcon size={32} className="muted-ico" />
                  <div className="pill-row">
                    <button
                      type="button"
                      className="btn primary"
                      onClick={() => startCreateEntry()}
                    >
                      <PlusIcon size={15} />
                      <span>新建密码</span>
                    </button>
                    <button
                      type="button"
                      className="btn ghost"
                      onClick={() => handleSelectNav('import')}
                    >
                      <UploadIcon size={14} />
                      <span>导入 KeePassXC</span>
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}

        {token && nav === 'biometrics' && (
          <section className="page-grid" aria-label="指纹与生物识别设备">
            <div className="panel">
              <div className="section-head">
                <h2>已检测硬件</h2>
                <button type="button" className="btn ghost" onClick={() => void refreshAll()}>
                  <RefreshIcon size={14} />
                  <span>重新扫描</span>
                </button>
              </div>
              <div className="card-list">
                {bioDevices.length === 0 ? (
                  <div className="empty-box">未检测到指纹硬件</div>
                ) : (
                  bioDevices.map((dev) => (
                    <div key={dev.id} className="device-card">
                      <div>
                        <div className="entry-title">{dev.name}</div>
                        <div className="entry-sub mono">
                          {formatDriverLabel(dev.driver)} · {dev.path}
                        </div>
                      </div>
                      <div className="pill-row">
                        <span className="badge ok">
                          {dev.trust_boundary === 'hardware_crypto_bound' ? '硬件加密' : '外置门禁'}
                        </span>
                        {dev.supports_hmac_secret && <span className="badge">HMAC-SECRET</span>}
                        {dev.supports_on_chip_enroll && <span className="badge">芯片内录入</span>}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="panel">
              <h2>已绑定指纹槽位</h2>
              <div className="card-list">
                {hardwareSlots.length === 0 ? (
                  <div className="empty-box">尚未绑定外置指纹槽位</div>
                ) : (
                  hardwareSlots.map((slot) => (
                    <div key={slot.slot_id} className="device-card">
                      <div>
                        <div className="entry-title">{slot.label}</div>
                        <div className="entry-sub mono">
                          {slot.slot_id} · {formatDriverLabel(slot.provider)}
                        </div>
                      </div>
                      <span className="badge ok">已启用</span>
                    </div>
                  ))
                )}
              </div>
              <div className="cmd-bar">
                <code className="mono">wire-pass bio enroll</code>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => void handleCopyPlain('wire-pass bio enroll', '已复制绑定命令')}
                >
                  <CopyIcon size={14} />
                  <span>复制绑定命令</span>
                </button>
              </div>
            </div>
          </section>
        )}

        {token && nav === 'mobile' && (
          <section className="page-grid" aria-label="手机零主密码配对">
            <div className="panel form-grid">
              <h2>授权新手机（仅日常网站区）</h2>
              <input
                className="input"
                type="password"
                placeholder="主密码"
                value={masterPass}
                onChange={(e) => setMasterPass(e.target.value)}
                aria-label="授权手机的主密码"
              />
              {!hasLocalSecretKey && (
                <input
                  className="input mono"
                  type="password"
                  placeholder="离线安全密钥 (WP-...)"
                  value={secretKey}
                  onChange={(e) => setSecretKey(e.target.value)}
                  aria-label="授权手机的离线密钥"
                />
              )}
              <textarea
                className="input mono area"
                placeholder="粘贴手机端生成的配对二维码 JSON"
                value={mobileJson}
                onChange={(e) => setMobileJson(e.target.value)}
                aria-label="手机配对请求 JSON"
              />
              <button
                type="button"
                className="btn primary"
                onClick={() => void handleEnrollMobile()}
              >
                授权手机访问日常区
              </button>
            </div>

            <div className="panel">
              <h2>已配对设备</h2>
              <div className="card-list">
                {deviceSlots.length === 0 ? (
                  <div className="empty-box">暂无已配对手机</div>
                ) : (
                  deviceSlots.map((slot) => (
                    <div key={slot.device_id} className="device-card">
                      <div>
                        <div className="entry-title">{slot.label}</div>
                        <div className="entry-sub mono">
                          {slot.kind} ·{' '}
                          {slot.allowed_compartments
                            .map((c) => COMPARTMENT_LABELS[c])
                            .join('、')}
                        </div>
                      </div>
                      {slot.revoked ? (
                        <span className="badge danger">已吊销</span>
                      ) : (
                        <button
                          type="button"
                          className="btn danger-ghost"
                          onClick={() => void handleRevokeMobile(slot.device_id)}
                        >
                          吊销并轮换密钥
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}

        {token && nav === 'import' && (
          <div className="center-stage top">
            <section className="panel import-box" aria-label="从 KeePassXC 导入">
              <h2>从 KeePassXC 导入 (.kdbx 3.1 / 4.0)</h2>
              <div className="form-grid">
                <label className="file-drop">
                  <UploadIcon size={18} />
                  <span>{kdbxFileName || '选择 .kdbx 数据库文件'}</span>
                  <input
                    type="file"
                    accept=".kdbx"
                    className="sr-only"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) {
                        setKdbxFileName(file.name);
                        void file
                          .arrayBuffer()
                          .then((buf) => setKdbxB64(arrayBufferToBase64(buf)));
                      }
                    }}
                  />
                </label>

                <label className="file-drop subtle">
                  <KeyIcon size={15} />
                  <span>{keyfileName || '附加密钥文件（可选 .key / .keyx）'}</span>
                  <input
                    type="file"
                    className="sr-only"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) {
                        setKeyfileName(file.name);
                        void file
                          .arrayBuffer()
                          .then((buf) => setKeyfileB64(arrayBufferToBase64(buf)));
                      }
                    }}
                  />
                </label>

                <input
                  className="input"
                  type="password"
                  placeholder="KeePassXC 数据库主密码"
                  value={kdbxPass}
                  onChange={(e) => setKdbxPass(e.target.value)}
                  aria-label="KeePassXC 主密码"
                />

                <div className="comp-picker">
                  {(['daily', 'agent', 'critical'] as const).map((c) => (
                    <button
                      key={c}
                      type="button"
                      className={`seg-btn ${kdbxTarget === c ? 'active' : ''} comp-${c}`}
                      onClick={() => setKdbxTarget(c)}
                    >
                      {COMPARTMENT_LABELS[c]}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  className="btn primary full"
                  onClick={() => void handleImportKdbx()}
                >
                  开始导入
                </button>
              </div>
            </section>
          </div>
        )}

        {token && nav === 'audit' && (
          <section className="page-single" aria-label="防篡改安全日志">
            <div className="panel">
              <div className="section-head">
                <h2>安全日志</h2>
                <button type="button" className="btn ghost" onClick={() => void refreshAll()}>
                  <RefreshIcon size={14} />
                  <span>刷新</span>
                </button>
              </div>
              <div className="card-list">
                {audit.length === 0 ? (
                  <div className="empty-box">暂无安全事件</div>
                ) : (
                  audit.map((ev) => (
                    <div key={ev.seq} className="device-card">
                      <div>
                        <div className="entry-title">
                          #{ev.seq} {ACTION_LABELS[ev.action] ?? ev.action} · {ev.target}
                        </div>
                        <div className="entry-sub mono">
                          {ev.actor} · {ev.timestamp} · {ev.entry_hash.slice(0, 14)}
                        </div>
                      </div>
                      <span className={`badge ${ev.outcome === 'ok' ? 'ok' : 'danger'}`}>
                        {ev.outcome === 'ok' ? '成功' : '拦截'}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}
        {nav === 'settings' && (
          <SettingsPage
            settings={settings}
            isTauri={Boolean(tauri)}
            vaultDir={status?.vault_dir || bootVaultDir}
            sshAgentSocket={sshAgentSocket}
            daemonUrl={daemonUrl}
            token={token}
            circuitTripped={Boolean(status?.circuit_tripped)}
            activeLeases={leases.length}
            onSaveSettings={handleSaveSettings}
            onResetCircuit={handleResetCircuit}
            onPreviewPassword={handlePreviewPassword}
            onSaveConnection={(url, tok) => {
              setDaemonUrl(url);
              setToken(tok);
              showToast('已更新本地服务连接');
            }}
            onOpenWizard={() => setWizardOpen(true)}
            onCopyText={handleCopyPlain}
          />
        )}
      </main>

      {quickPickOpen && (
        <div className="modal-backdrop" onClick={() => setQuickPickOpen(false)}>
          <div
            className="modal-card quick-pick"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="快速复制密码"
          >
            <div className="search-wrap lg">
              <SearchIcon size={16} className="search-ico" />
              <input
                autoFocus
                className="search-input"
                placeholder={`输入关键词，回车复制密码（${settings.clipboard_clear_secs}秒自动清除）...`}
                value={quickPickQuery}
                onChange={(e) => setQuickPickQuery(e.target.value)}
                onKeyDown={(e) => {
                  const first = quickPickMatches[0];
                  if (e.key === 'Enter' && first) {
                    void handleQuickPickCopy(first);
                  }
                }}
              />
            </div>
            <div className="card-list">
              {quickPickMatches.length === 0 ? (
                <div className="empty-box">无匹配条目</div>
              ) : (
                quickPickMatches.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className="entry-item"
                    onClick={() => void handleQuickPickCopy(item)}
                  >
                    <span className={`avatar comp-${item.compartment}`}>
                      {item.title.slice(0, 1).toUpperCase()}
                    </span>
                    <div className="entry-text">
                      <span className="entry-title">{item.title}</span>
                      <span className="entry-sub mono">{item.handle}</span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {notice && (
        <div className="toast" role="status">
          {notice}
        </div>
      )}
    </div>
  );
}
