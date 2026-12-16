import { KeyboardEvent as ReactKeyboardEvent, useState } from 'react';
import { BrowserIntegrationStatus, CliAndSkillStatus } from './api';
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
}

export const DEFAULT_SETTINGS: DesktopSettings = {
  global_summon_shortcut: 'CommandOrControl+Shift+Space',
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
  ssh_agent_enabled: true
};

type SettingsTab = 'general' | 'security' | 'shortcuts' | 'browser' | 'cli' | 'generator';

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

export function isMacPlatform(): boolean {
  return /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent);
}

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
  daemonUrl: string;
  token: string;
  circuitTripped: boolean;
  quickUnlockCount: number;
  browsers: BrowserIntegrationStatus[];
  cliStatus: CliAndSkillStatus | null;
  onSaveSettings: (next: DesktopSettings) => Promise<void>;
  onResetCircuit: () => Promise<void>;
  onClearQuickUnlock: () => Promise<void>;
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
  { limit: 3, label: '3 域名 / 5秒（严格）' },
  { limit: 5, label: '5 域名 / 5秒' },
  { limit: 10, label: '10 域名 / 5秒' }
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
  daemonUrl,
  token,
  circuitTripped,
  quickUnlockCount,
  browsers,
  cliStatus,
  onSaveSettings,
  onResetCircuit,
  onClearQuickUnlock,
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
    { id: 'shortcuts', label: '快捷键' },
    { id: 'browser', label: '浏览器' },
    { id: 'cli', label: 'CLI 与 Skill' },
    { id: 'generator', label: '密码生成' }
  ];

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
                  label="开机自动启动 WirePass"
                  badge={isTauri ? '系统登录项' : '仅桌面端'}
                  checked={settings.launch_at_login}
                  disabled={saving}
                  onChange={(v) => void commit({ launch_at_login: v })}
                />
                <ToggleRow
                  label="关闭窗口时隐藏到菜单栏后台"
                  badge="保持全局快捷键与插件可用"
                  checked={settings.minimize_to_tray_on_close}
                  disabled={saving}
                  onChange={(v) => void commit({ minimize_to_tray_on_close: v })}
                />
                <ToggleRow
                  label="启动时直接隐藏到菜单栏"
                  checked={settings.start_minimized}
                  disabled={saving}
                  onChange={(v) => void commit({ start_minimized: v })}
                />
                <ToggleRow
                  label="防截屏与录屏保护"
                  badge="NSWindowSharingNone / WDA"
                  checked={settings.prevent_screen_capture}
                  disabled={saving}
                  onChange={(v) => void commit({ prevent_screen_capture: v })}
                />
                <ToggleRow
                  label="保存 .kdbx 前自动生成 .old.kdbx 备份"
                  checked={settings.backup_before_save}
                  disabled={saving}
                  onChange={(v) => void commit({ backup_before_save: v })}
                />
              </div>
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <FolderIcon size={16} />
                  <h2>当前 .kdbx 数据库</h2>
                </div>
                <button type="button" className="btn ghost compact-btn" onClick={onOpenWizard}>
                  <CompassIcon size={14} />
                  <span>切换或新建数据库</span>
                </button>
              </div>
              <code className="code-box mono">{dbPath || '未打开 .kdbx 文件'}</code>
              {keyfilePath && (
                <div className="field-group">
                  <span className="field-label">本机密钥文件 (.keyx)</span>
                  <code className="code-box mono">{keyfilePath}</code>
                </div>
              )}
            </div>

            <div className="panel">
              <div className="section-head">
                <div className="title-with-icon">
                  <SettingsIcon size={15} />
                  <h2>高级 · 本地服务连接</h2>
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
                      本地守护进程地址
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
                      会话令牌 (Bearer Token)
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
              <h2>自动上锁、内存与剪贴板安全</h2>
            </div>

            <div className="setting-block">
              <span className="field-label">系统无操作自动上锁</span>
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
                label="系统锁屏或休眠时立即自动上锁"
                badge="推荐开启"
                checked={settings.lock_on_screen_lock}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_screen_lock: v })}
              />
              <ToggleRow
                label="关闭 / 隐藏主窗口时立即上锁"
                checked={settings.lock_on_minimize}
                disabled={saving}
                onChange={(v) => void commit({ lock_on_minimize: v })}
              />
              <div className="setting-row">
                <div className="setting-meta">
                  <span className="setting-title">生物识别快速解锁（RAM 加密会话）</span>
                  <span className="badge ok">{quickUnlockCount} 个已就绪</span>
                </div>
                {quickUnlockCount > 0 && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onClearQuickUnlock()}
                  >
                    清除缓存密钥
                  </button>
                )}
              </div>
            </div>

            <div className="setting-block">
              <span className="field-label">复制密码后自动清空剪贴板（哈希校验，仅清空自身密码）</span>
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

            <div className="setting-list">
              <ShortcutRecorderRow
                label="全局呼出 WirePass"
                tag={isTauri ? '系统全局' : '仅桌面端'}
                value={settings.global_summon_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ global_summon_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="快速搜索复制"
                tag="应用内"
                value={settings.quick_pick_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ quick_pick_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="新建密码条目"
                tag="应用内"
                value={settings.new_entry_shortcut}
                disabled={saving}
                onChange={(v) => void commit({ new_entry_shortcut: v })}
              />
              <ShortcutRecorderRow
                label="立即锁定保险库"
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
              <h2>浏览器集成（自动配置 Native Messaging Host）</h2>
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
                自定义开发版扩展 ID（加载未打包扩展时可选填，重新开关浏览器生效）
              </label>
              <input
                id="ext-id"
                className="input mono"
                placeholder="例如 abcdefghijklmnopqrstuvwxyz123456"
                value={customExtId}
                onChange={(e) => setCustomExtId(e.target.value)}
              />
            </div>

            <div className="setting-block">
              <div className="section-head">
                <span className="field-label">浏览器防批量收割熔断阈值</span>
                {circuitTripped && (
                  <button
                    type="button"
                    className="btn danger-ghost compact-btn"
                    onClick={() => void onResetCircuit()}
                  >
                    解除当前熔断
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
                  <h2>wirepass 命令行工具（CLI）</h2>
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
                    {cliStatus?.cli_installed ? '重新安装' : '一键安装到 PATH'}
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
                  <h2>AI Agent Skill（SKILL.md · 无 MCP）</h2>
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
                  <span>一键安装 Skill 到本机 Agent 目录</span>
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
                <h2>内置 SSH Agent</h2>
              </div>
              <div className="setting-list">
                <ToggleRow
                  label="启用内置 Ed25519 SSH Agent"
                  badge="重启应用后生效"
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
              <h2>默认密码生成规则</h2>
            </div>

            <div className="setting-block">
              <span className="field-label">随机强密码长度</span>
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
                label="包含特殊符号 (!@#$%...)"
                checked={settings.gen_include_symbols}
                disabled={saving}
                onChange={(v) => void commit({ gen_include_symbols: v })}
              />
            </div>

            <div className="setting-block">
              <span className="field-label">词组密码词数</span>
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
