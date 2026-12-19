import {
  buildFillRequest,
  buildOriginQuery,
  buildTotpRequest,
  createEphemeralKeyMaterial,
  ExtensionLocale,
  extractSafeOrigin,
  resolveLocale
} from './core';

const NATIVE_HOST_NAME = 'com.k0ngk0ng.wire_pass';

interface BackgroundMessages {
  nativeHostError: string;
  unsupportedOrigin: string;
  unsupportedAction: string;
}

const BG_MESSAGES: Record<ExtensionLocale, BackgroundMessages> = {
  en: {
    nativeHostError: 'Native host error',
    unsupportedOrigin: 'No active web origin',
    unsupportedAction: 'Unsupported action'
  },
  zh: {
    nativeHostError: '桌面端本地通信错误',
    unsupportedOrigin: '当前标签页无可用网页来源',
    unsupportedAction: '不支持的操作'
  }
};

function getBgMessages(): BackgroundMessages {
  const locale = resolveLocale(
    navigator.languages?.length ? navigator.languages : [navigator.language]
  );
  return BG_MESSAGES[locale];
}

interface DaemonMessage {
  op: string;
  [key: string]: unknown;
}

interface PopupRequest {
  type: 'status' | 'pair' | 'query_active' | 'fill_active' | 'totp_active' | 'lock';
  entryId?: string;
}

function sendNative(payload: DaemonMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, payload, (response) => {
      if (chrome.runtime.lastError) {
        resolve({
          status: 'error',
          code: 'native_host_unavailable',
          message: chrome.runtime.lastError.message ?? getBgMessages().nativeHostError
        });
        return;
      }
      resolve((response as Record<string, unknown>) ?? { status: 'error', code: 'empty' });
    });
  });
}

async function ensureSessionPaired(): Promise<Record<string, unknown>> {
  const existing = await chrome.storage.session.get(['sessionId', 'sasCode']);
  if (typeof existing['sessionId'] === 'string') {
    return {
      status: 'paired',
      session_id: existing['sessionId'],
      sas_code: existing['sasCode']
    };
  }
  const keyMat = await createEphemeralKeyMaterial();
  const resp = await sendNative({
    op: 'pair_start',
    client_pub_b64: keyMat.publicKeyB64,
    browser_name: navigator.userAgent.includes('Firefox') ? 'firefox' : 'chromium'
  });
  if (resp['status'] === 'pair_challenge') {
    await chrome.storage.session.set({
      sessionId: resp['session_id'],
      sasCode: resp['sas_code']
    });
  }
  return resp;
}

async function getActiveTab(): Promise<chrome.tabs.Tab | null> {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] ?? null;
}

async function handlePopupRequest(req: PopupRequest): Promise<Record<string, unknown>> {
  if (req.type === 'status') {
    return sendNative({ op: 'status' });
  }
  if (req.type === 'pair') {
    return ensureSessionPaired();
  }
  if (req.type === 'lock') {
    await chrome.storage.session.clear();
    return sendNative({ op: 'lock' });
  }
  const tab = await getActiveTab();
  const origin = tab?.url ? extractSafeOrigin(tab.url) : null;
  if (!tab?.id || !origin) {
    return {
      status: 'error',
      code: 'unsupported_origin',
      message: getBgMessages().unsupportedOrigin
    };
  }
  if (req.type === 'query_active') {
    return sendNative(buildOriginQuery(origin) as unknown as DaemonMessage);
  }
  if (req.type === 'totp_active' && req.entryId) {
    return sendNative(buildTotpRequest(origin, req.entryId) as unknown as DaemonMessage);
  }
  if (req.type === 'fill_active' && req.entryId) {
    const gestureToken = crypto.randomUUID();
    const fillResp = await sendNative(
      buildFillRequest(origin, req.entryId, gestureToken) as unknown as DaemonMessage
    );
    if (fillResp['status'] === 'fill_credential') {
      await chrome.tabs.sendMessage(tab.id, {
        type: 'wire_pass_apply_fill',
        origin,
        username: fillResp['username'],
        password: fillResp['password'],
        totp: fillResp['totp']
      });
    }
    return fillResp;
  }
  return {
    status: 'error',
    code: 'bad_request',
    message: getBgMessages().unsupportedAction
  };
}

chrome.runtime.onMessage.addListener((message: PopupRequest, _sender, sendResponse) => {
  void handlePopupRequest(message).then(sendResponse);
  return true;
});
