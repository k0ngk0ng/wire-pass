interface OriginCandidate {
  entry_id: string;
  compartment: string;
  title: string;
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

function sendBg(payload: Record<string, unknown>): Promise<BgResponse> {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp: BgResponse) => {
      resolve(resp ?? { status: 'error', message: 'No response' });
    });
  });
}

function byId(id: string): HTMLElement | null {
  return document.getElementById(id);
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
    sasEl.textContent = `SAS ${pair.sas_code}`;
  }

  const st = await sendBg({ type: 'status' });
  statusEl.textContent = st.state === 'warm' ? 'WARM' : 'LOCKED';
  statusEl.dataset['state'] = st.state === 'warm' ? 'warm' : 'locked';

  const query = await sendBg({ type: 'query_active' });
  listEl.replaceChildren();

  if (query.status === 'origin_matches') {
    originEl.textContent = query.origin ?? '';
    const items = query.candidates ?? [];
    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-row';
      empty.textContent = 'No credentials';
      listEl.appendChild(empty);
      return;
    }
    for (const item of items) {
      const row = document.createElement('div');
      row.className = 'candidate-row';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'candidate-btn';
      btn.setAttribute('aria-label', `Fill ${item.title}`);

      const title = document.createElement('span');
      title.className = 'candidate-title';
      title.textContent = item.title;

      const badge = document.createElement('span');
      badge.className = 'candidate-tier';
      badge.textContent = item.requires_biometric ? 'BIO' : 'FILL';

      btn.append(title, badge);
      btn.addEventListener('click', () => {
        void sendBg({ type: 'fill_active', entryId: item.entry_id }).then((res) => {
          if (res.status === 'fill_credential') {
            window.close();
          } else {
            originEl.textContent = res.message ?? 'Blocked';
          }
        });
      });

      const totpBtn = document.createElement('button');
      totpBtn.type = 'button';
      totpBtn.className = 'icon-btn';
      totpBtn.textContent = 'OTP';
      totpBtn.setAttribute('aria-label', `Copy TOTP for ${item.title}`);
      totpBtn.addEventListener('click', () => {
        void sendBg({ type: 'totp_active', entryId: item.entry_id }).then((res) => {
          if (res.status === 'totp_code' && res.code) {
            void navigator.clipboard.writeText(res.code);
            totpBtn.textContent = `${res.code}`;
          }
        });
      });

      row.append(btn, totpBtn);
      listEl.appendChild(row);
    }
  } else {
    originEl.textContent = query.message ?? query.code ?? 'Locked';
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const lockBtn = byId('lock-btn');
  if (lockBtn) {
    lockBtn.addEventListener('click', () => {
      void sendBg({ type: 'lock' }).then(() => refreshPopup());
    });
  }
  void refreshPopup();
});
