import { ExtensionLocale, resolveLocale } from './core';

interface OriginCandidate {
  entry_id: string;
  compartment: string;
  title: string;
  username?: string;
  has_totp?: boolean;
  tier: string;
  requires_biometric: boolean;
}

interface BgResponse {
  status: string;
  state?: string;
  origin?: string;
  candidates?: OriginCandidate[];
  sas_code?: string;
  code?: string;
  remaining_secs?: number;
  message?: string;
}

interface PopupMessages {
  sasAria: string;
  sasPrefix: string;
  unlocked: string;
  locked: string;
  lockButton: string;
  lockButtonAria: string;
  candidateListAria: string;
  noSavedPasswords: string;
  fill: string;
  fillAria: (title: string) => string;
  biometric: string;
  totp: string;
  totpAria: (title: string) => string;
  notConnected: string;
  blocked: string;
  vaultLockedPrompt: string;
  unlockButton: string;
}

const POPUP_MESSAGES: Record<ExtensionLocale, PopupMessages> = {
  en: {
    sasAria: 'Session verification code',
    sasPrefix: 'Verify',
    unlocked: 'Unlocked',
    locked: 'Locked',
    lockButton: 'Lock',
    lockButtonAria: 'Lock vault',
    candidateListAria: 'Matching credentials for this site',
    noSavedPasswords: 'No saved passwords for this site',
    fill: 'Fill',
    fillAria: (title: string) => `Fill ${title}`,
    biometric: 'Biometric',
    totp: 'TOTP',
    totpAria: (title: string) => `Copy TOTP for ${title}`,
    notConnected: 'Not connected to WirePass desktop',
    blocked: 'Blocked',
    vaultLockedPrompt: 'Vault is locked. Unlock it in WirePass desktop.',
    unlockButton: 'Unlock WirePass'
  },
  zh: {
    sasAria: '会话核验码',
    sasPrefix: '核验',
    unlocked: '已解锁',
    locked: '已锁定',
    lockButton: '锁库',
    lockButtonAria: '锁定保险库',
    candidateListAria: '当前网站匹配凭证',
    noSavedPasswords: '当前网站暂无保存密码',
    fill: '填充',
    fillAria: (title: string) => `填充 ${title}`,
    biometric: '需指纹',
    totp: '验证码',
    totpAria: (title: string) => `复制 ${title} 的动态验证码`,
    notConnected: '未连接到 WirePass 桌面端',
    blocked: '已拦截',
    vaultLockedPrompt: '保险库已锁定，请先在桌面端解锁',
    unlockButton: '解锁 WirePass'
  }
};

const locale: ExtensionLocale = resolveLocale(
  navigator.languages?.length ? navigator.languages : [navigator.language]
);
const text: PopupMessages = POPUP_MESSAGES[locale];

function sendBg(payload: Record<string, unknown>): Promise<BgResponse> {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp: BgResponse) => {
      resolve(resp ?? { status: 'error', message: text.notConnected });
    });
  });
}

function byId(id: string): HTMLElement | null {
  return document.getElementById(id);
}

function applyStaticLocale(): void {
  document.documentElement.lang = locale === 'zh' ? 'zh-CN' : 'en';
  const sasEl = byId('sas-badge');
  if (sasEl) {
    sasEl.setAttribute('aria-label', text.sasAria);
  }
  const statusEl = byId('vault-state');
  if (statusEl) {
    statusEl.textContent = text.locked;
  }
  const lockBtn = byId('lock-btn');
  if (lockBtn) {
    lockBtn.textContent = text.lockButton;
    lockBtn.setAttribute('aria-label', text.lockButtonAria);
  }
  const listEl = byId('candidate-list');
  if (listEl) {
    listEl.setAttribute('aria-label', text.candidateListAria);
  }
}

async function refreshPopup(): Promise<void> {
  const statusEl = byId('vault-state');
  const originEl = byId('active-origin');
  const listEl = byId('candidate-list');
  const sasEl = byId('sas-badge');
  if (!statusEl || !originEl || !listEl || !sasEl) {
    return;
  }

  const pair = await sendBg({ type: 'pair' });
  if (pair.sas_code) {
    sasEl.textContent = `${text.sasPrefix} ${pair.sas_code}`;
  }

  const st = await sendBg({ type: 'status' });
  statusEl.textContent = st.state === 'warm' ? text.unlocked : text.locked;
  statusEl.dataset['state'] = st.state === 'warm' ? 'warm' : 'locked';

  const query = await sendBg({ type: 'query_active' });
  listEl.replaceChildren();

  if (query.status === 'origin_matches') {
    originEl.textContent = query.origin ?? '';
    const items = query.candidates ?? [];
    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-row';
      empty.textContent = text.noSavedPasswords;
      listEl.appendChild(empty);
      return;
    }
    for (const item of items) {
      const row = document.createElement('div');
      row.className = 'candidate-row';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'candidate-btn';
      btn.setAttribute('aria-label', text.fillAria(item.title));

      const meta = document.createElement('span');
      meta.className = 'candidate-meta';

      const title = document.createElement('span');
      title.className = 'candidate-title';
      title.textContent = item.title;
      meta.appendChild(title);

      if (item.username) {
        const sub = document.createElement('span');
        sub.className = 'candidate-sub';
        sub.textContent = item.username;
        meta.appendChild(sub);
      }

      const badge = document.createElement('span');
      badge.className = 'candidate-tier';
      badge.textContent = item.requires_biometric ? text.biometric : text.fill;

      btn.append(meta, badge);
      btn.addEventListener('click', () => {
        void sendBg({ type: 'fill_active', entryId: item.entry_id }).then((res) => {
          if (res.status === 'fill_credential') {
            window.close();
          } else {
            originEl.textContent = res.message ?? text.blocked;
          }
        });
      });

      row.appendChild(btn);

      if (item.has_totp !== false) {
        const totpBtn = document.createElement('button');
        totpBtn.type = 'button';
        totpBtn.className = 'icon-btn';
        totpBtn.textContent = text.totp;
        totpBtn.setAttribute('aria-label', text.totpAria(item.title));
        totpBtn.addEventListener('click', () => {
          void sendBg({ type: 'totp_active', entryId: item.entry_id }).then((res) => {
            if (res.status === 'totp_code' && res.code) {
              void navigator.clipboard.writeText(res.code);
              totpBtn.textContent = `${res.code}`;
            }
          });
        });
        row.appendChild(totpBtn);
      }

      listEl.appendChild(row);
    }
  } else {
    originEl.textContent = query.message ?? query.code ?? text.vaultLockedPrompt;
    if (st.state !== 'warm' && st.status !== 'error') {
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'candidate-btn';
      unlockBtn.textContent = text.unlockButton;
      unlockBtn.addEventListener('click', () => {
        void sendBg({ type: 'request_unlock' });
        let tries = 0;
        const timer = window.setInterval(() => {
          tries += 1;
          if (tries > 30) {
            window.clearInterval(timer);
            return;
          }
          void sendBg({ type: 'status' }).then((nextSt) => {
            if (nextSt.state === 'warm') {
              window.clearInterval(timer);
              void refreshPopup();
            }
          });
        }, 1000);
      });
      listEl.appendChild(unlockBtn);
    }
  }
}

document.addEventListener('DOMContentLoaded', () => {
  applyStaticLocale();
  const lockBtn = byId('lock-btn');
  if (lockBtn) {
    lockBtn.addEventListener('click', () => {
      void sendBg({ type: 'lock' }).then(() => refreshPopup());
    });
  }
  void refreshPopup();
});
