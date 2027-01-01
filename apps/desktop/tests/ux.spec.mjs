import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { disableElementSpellcheck } from '../src/inputPolicy.ts';
import {
  clampContextMenuPosition,
  computeNextExpandedGroupsOnSidebarClick,
  getEntryUrls,
  isFilePermissionError,
  normalizeEntryUrls,
  searchMatchedFolders,
  shouldFocusUnlockPassword
} from '../src/searchHelpers.ts';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DESKTOP_DIR = path.resolve(TESTS_DIR, '..');
const SRC_DIR = path.join(DESKTOP_DIR, 'src');

const sampleTree = {
  uuid: 'root',
  name: 'WirePass',
  is_recycle_bin: false,
  entry_count: 1,
  children: [
    {
      uuid: 'g-work',
      name: 'Work',
      is_recycle_bin: false,
      entry_count: 2,
      children: [
        {
          uuid: 'g-ops',
          name: 'Prod Ops',
          is_recycle_bin: false,
          entry_count: 4,
          children: []
        }
      ]
    },
    {
      uuid: 'g-daily',
      name: '日常网站',
      is_recycle_bin: false,
      entry_count: 3,
      children: []
    },
    {
      uuid: 'g-trash',
      name: 'Recycle Bin',
      is_recycle_bin: true,
      entry_count: 1,
      children: []
    }
  ]
};

test('all desktop text inputs and textareas disable spellcheck, autocorrect, and autocapitalize', () => {
  const indexHtml = fs.readFileSync(path.join(DESKTOP_DIR, 'index.html'), 'utf8');
  assert.ok(indexHtml.includes('spellcheck="false"'), 'index.html must disable spellcheck globally');

  const tsxFiles = fs
    .readdirSync(SRC_DIR)
    .filter((f) => f.endsWith('.tsx'))
    .map((f) => path.join(SRC_DIR, f));
  const violations = [];
  const tagRe = /<(input|textarea)\b([\s\S]*?)\/?>/g;
  for (const filePath of tsxFiles) {
    const src = fs.readFileSync(filePath, 'utf8');
    let match;
    while ((match = tagRe.exec(src)) !== null) {
      const tag = match[1];
      const attrs = match[2] ?? '';
      if (
        tag === 'input' &&
        (attrs.includes('type="checkbox"') ||
          attrs.includes('type="file"') ||
          attrs.includes('type="radio"') ||
          attrs.includes('type="range"'))
      ) {
        continue;
      }
      const line = src.slice(0, match.index).split('\n').length;
      const rel = path.relative(DESKTOP_DIR, filePath);
      if (!attrs.includes('spellCheck={false}')) {
        violations.push(`${rel}:${line} <${tag}> missing spellCheck={false}`);
      }
      if (!attrs.includes('autoCorrect="off"')) {
        violations.push(`${rel}:${line} <${tag}> missing autoCorrect="off"`);
      }
      if (!attrs.includes('autoCapitalize="off"')) {
        violations.push(`${rel}:${line} <${tag}> missing autoCapitalize="off"`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test('disableElementSpellcheck sets attributes on inputs and textareas only', () => {
  const attrs = new Map();
  const fakeInput = {
    tagName: 'INPUT',
    spellcheck: true,
    setAttribute(k, v) {
      attrs.set(k, v);
    }
  };
  disableElementSpellcheck(fakeInput);
  assert.equal(fakeInput.spellcheck, false);
  assert.equal(attrs.get('spellcheck'), 'false');
  assert.equal(attrs.get('autocorrect'), 'off');
  assert.equal(attrs.get('autocapitalize'), 'off');

  const divAttrs = new Map();
  const fakeDiv = {
    tagName: 'DIV',
    isContentEditable: false,
    spellcheck: true,
    setAttribute(k, v) {
      divAttrs.set(k, v);
    }
  };
  disableElementSpellcheck(fakeDiv);
  assert.equal(divAttrs.size, 0);
});

test('searchMatchedFolders matches nested folders by name or path and filters recycle bin', () => {
  assert.deepEqual(searchMatchedFolders(sampleTree, '   ', false), []);

  const opsHits = searchMatchedFolders(sampleTree, 'ops', false);
  assert.equal(opsHits.length, 1);
  assert.equal(opsHits[0].uuid, 'g-ops');
  assert.equal(opsHits[0].path, 'Work / Prod Ops');
  assert.equal(opsHits[0].entryCount, 4);

  const multiTokenHits = searchMatchedFolders(sampleTree, 'work prod', false);
  assert.equal(multiTokenHits.length, 1);
  assert.equal(multiTokenHits[0].uuid, 'g-ops');

  const zhHits = searchMatchedFolders(sampleTree, '日常', false);
  assert.equal(zhHits.length, 1);
  assert.equal(zhHits[0].uuid, 'g-daily');

  assert.equal(searchMatchedFolders(sampleTree, 'recycle', false).length, 0);
  assert.equal(searchMatchedFolders(sampleTree, 'recycle', true).length, 1);
});

test('clicking a sidebar folder expands it, collapses only when already active and expanded', () => {
  const expanded1 = computeNextExpandedGroupsOnSidebarClick({
    currentExpanded: new Set(),
    ancestors: ['root', 'g-work'],
    targetUuid: 'g-work',
    hasChildren: true,
    wasAlreadyActive: false
  });
  assert.equal(expanded1.has('g-work'), true);
  assert.equal(expanded1.has('root'), true);

  const expanded2 = computeNextExpandedGroupsOnSidebarClick({
    currentExpanded: new Set(['root', 'g-work']),
    ancestors: ['root', 'g-work'],
    targetUuid: 'g-work',
    hasChildren: true,
    wasAlreadyActive: false
  });
  assert.equal(expanded2.has('g-work'), true);

  const collapsed = computeNextExpandedGroupsOnSidebarClick({
    currentExpanded: new Set(['root', 'g-work']),
    ancestors: ['root', 'g-work'],
    targetUuid: 'g-work',
    hasChildren: true,
    wasAlreadyActive: true
  });
  assert.equal(collapsed.has('g-work'), false);

  const leaf = computeNextExpandedGroupsOnSidebarClick({
    currentExpanded: new Set(),
    ancestors: ['root', 'g-work', 'g-ops'],
    targetUuid: 'g-ops',
    hasChildren: false,
    wasAlreadyActive: false
  });
  assert.equal(leaf.has('g-work'), true);
  assert.equal(leaf.has('g-ops'), false);
});

test('multi-URL helpers normalize, deduplicate, and fall back to legacy single url', () => {
  assert.deepEqual(
    normalizeEntryUrls([
      '  https://a.example.com  ',
      '',
      'HTTPS://A.EXAMPLE.COM',
      'https://b.example.com/login',
      '   '
    ]),
    ['https://a.example.com', 'https://b.example.com/login']
  );

  assert.deepEqual(
    getEntryUrls({
      url: 'https://primary.example.com',
      urls: ['https://primary.example.com', 'https://mirror.example.com']
    }),
    ['https://primary.example.com', 'https://mirror.example.com']
  );

  assert.deepEqual(getEntryUrls({ url: 'https://legacy.example.com' }), [
    'https://legacy.example.com'
  ]);
  assert.deepEqual(getEntryUrls({ url: '   ', urls: [] }), []);
});

test('clampContextMenuPosition keeps floating menu inside viewport bounds', () => {
  assert.deepEqual(clampContextMenuPosition(120, 140, 210, 240, 1000, 800), {
    left: 120,
    top: 140
  });
  assert.deepEqual(clampContextMenuPosition(950, 760, 210, 240, 1000, 800), {
    left: 782,
    top: 552
  });
  assert.deepEqual(clampContextMenuPosition(-20, -10, 210, 240, 1000, 800), {
    left: 8,
    top: 8
  });
});

test('isFilePermissionError recognizes macOS EPERM and permission-denied errors', () => {
  assert.equal(isFilePermissionError('core error: io error: Operation not permitted (os error 1)'), true);
  assert.equal(isFilePermissionError('Permission denied (os error 13)'), true);
  assert.equal(isFilePermissionError('operation not permitted'), true);
  assert.equal(isFilePermissionError('authentication failed'), false);
  assert.equal(isFilePermissionError(''), false);
  assert.equal(isFilePermissionError(null), false);
});

test('macOS desktop bundle uses native NSOpenPanel, Info.plist usage descriptions, and bound signing', () => {
  const tauriDir = path.join(DESKTOP_DIR, 'src-tauri');
  const plistPath = path.join(tauriDir, 'Info.plist');
  assert.ok(fs.existsSync(plistPath), 'apps/desktop/src-tauri/Info.plist must exist');
  const plist = fs.readFileSync(plistPath, 'utf8');
  assert.ok(plist.includes('NSDocumentsFolderUsageDescription'));
  assert.ok(plist.includes('NSDesktopFolderUsageDescription'));
  assert.ok(plist.includes('NSDownloadsFolderUsageDescription'));

  const tauriConf = JSON.parse(fs.readFileSync(path.join(tauriDir, 'tauri.conf.json'), 'utf8'));
  assert.ok(tauriConf.bundle?.macOS?.signingIdentity, 'tauri.conf.json must configure bundle.macOS.signingIdentity');

  const mainRs = fs.readFileSync(path.join(tauriDir, 'src', 'main.rs'), 'utf8');
  assert.ok(
    !mainRs.includes('Command::new("osascript")'),
    'macOS file pickers must use native in-process NSOpenPanel/NSSavePanel instead of osascript'
  );
  assert.ok(
    mainRs.includes('reauthorize_vault_access'),
    'Tauri backend must expose reauthorize_vault_access command'
  );
  assert.ok(
    mainRs.includes('open_macos_privacy_settings'),
    'Tauri backend must expose open_macos_privacy_settings command'
  );
  assert.ok(
    mainRs.includes('wirepass-window-shown'),
    'Tauri backend must emit wirepass-window-shown when showing the window'
  );
  assert.ok(
    mainRs.includes('wirepass-window-focused'),
    'Tauri backend must emit wirepass-window-focused on WindowEvent::Focused'
  );
  const macDialogRs = fs.readFileSync(path.join(tauriDir, 'src', 'macos_dialog.rs'), 'utf8');
  assert.ok(
    macDialogRs.includes('activateIgnoringOtherApps') &&
      macDialogRs.includes('makeKeyAndOrderFront') &&
      macDialogRs.includes('makeFirstResponder'),
    'macOS focus helper must activate ignoring other apps, make window key, and assign WKWebView first responder'
  );
  const appTsx = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'App.tsx'), 'utf8');
  assert.ok(
    appTsx.includes('el.blur();'),
    'App.tsx must rebind focus via blur-then-focus when WKWebView keeps stale activeElement after hide/show'
  );
  assert.ok(
    !appTsx.includes("allowRun: nav === 'ai'"),
    'New entries in AI category must not pre-enable high-risk allowRun injection by default'
  );
  assert.ok(
    mainRs.includes('new_with_roles('),
    'Desktop backend must isolate in-memory admin_token from on-disk cli_token'
  );
  assert.ok(
    appTsx.includes('AuthorizationCenter') && appTsx.includes('wirepass-approval-requested'),
    'Desktop UI must mount AuthorizationCenter and listen for wirepass-approval-requested'
  );
  const iosSyncSwift = fs.readFileSync(
    path.join(DESKTOP_DIR, '..', 'mobile', 'ios', 'Sources', 'SyncSettingsView.swift'),
    'utf8'
  );
  assert.ok(
    iosSyncSwift.includes('LanApproverSheet'),
    'iOS app must provide LanApproverSheet for private-LAN approval'
  );
  const androidLanKt = path.join(
    DESKTOP_DIR,
    '..',
    'mobile',
    'android',
    'app',
    'src',
    'main',
    'java',
    'com',
    'k0ngk0ng',
    'wirepass',
    'LanApproverDialog.kt'
  );
  assert.ok(
    fs.existsSync(androidLanKt),
    'Android sync flavor must provide LanApproverDialog.kt for private-LAN approval'
  );
});

test('shouldFocusUnlockPassword focuses master password box only on visible locked vault view', () => {
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: true,
      isLocked: true,
      passwordGeneratorOpen: false,
      activeElementId: null
    }),
    true
  );
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: true,
      isLocked: true,
      passwordGeneratorOpen: false,
      activeElementId: 'unlock-kf',
      force: false
    }),
    false
  );
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: true,
      isLocked: true,
      passwordGeneratorOpen: false,
      activeElementId: 'unlock-kf',
      force: true
    }),
    true
  );
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: true,
      isLocked: false,
      passwordGeneratorOpen: false,
      activeElementId: null,
      force: true
    }),
    false
  );
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: false,
      isLocked: true,
      passwordGeneratorOpen: false,
      activeElementId: null,
      force: true
    }),
    false
  );
  assert.equal(
    shouldFocusUnlockPassword({
      booting: false,
      showWizard: false,
      isVaultView: true,
      isLocked: true,
      passwordGeneratorOpen: true,
      activeElementId: null,
      force: true
    }),
    false
  );
});

test('sidebar generator switches right pane while password fields keep modal', () => {
  const appSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'App.tsx'), 'utf8');
  const pwGenSrc = fs.readFileSync(
    path.join(DESKTOP_DIR, 'src', 'PasswordGeneratorModal.tsx'),
    'utf8'
  );
  assert.ok(pwGenSrc.includes('export function PasswordGeneratorView'));
  assert.ok(appSrc.includes("| 'generator'"));
  assert.ok(appSrc.includes("nav === 'generator'"));
  assert.ok(appSrc.includes("onClick={() => setNav('generator')}"));
  assert.ok(appSrc.includes('openPasswordGenerator({'));
});

test('vault view uses full-width list and modal entry detail without 3-column split', () => {
  const appSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'App.tsx'), 'utf8');
  assert.ok(!appSrc.includes('vault-columns'), 'vault view must not split into list + detail columns');
  assert.ok(!appSrc.includes('detail-column'), 'entry details must render in modal instead of side column');
  assert.ok(appSrc.includes('data-entry-detail-modal="true"'));
});

test('mobile apps request notification permission and notify on new approval requests', () => {
  const repoRoot = path.resolve(DESKTOP_DIR, '..', '..');
  const iosSwift = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'ios', 'Sources', 'SyncSettingsView.swift'),
    'utf8'
  );
  assert.ok(iosSwift.includes('UNUserNotificationCenter'));
  assert.ok(iosSwift.includes('requestAuthorization'));
  assert.ok(iosSwift.includes('ApprovalNotificationMonitor'));

  const syncManifest = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'android', 'app', 'src', 'sync', 'AndroidManifest.xml'),
    'utf8'
  );
  const mainManifest = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
    'utf8'
  );
  assert.ok(syncManifest.includes('POST_NOTIFICATIONS'));
  assert.ok(!mainManifest.includes('POST_NOTIFICATIONS'));

  const androidKt = fs.readFileSync(
    path.join(
      repoRoot,
      'apps',
      'mobile',
      'android',
      'app',
      'src',
      'main',
      'java',
      'com',
      'k0ngk0ng',
      'wirepass',
      'LanApproverDialog.kt'
    ),
    'utf8'
  );
  assert.ok(androidKt.includes('NotificationChannel'));
  assert.ok(androidKt.includes('ensureNotificationPermission'));
  assert.ok(androidKt.includes('startPolling'));
});

test('sidebar separates approvals and biometrics into dedicated single-column pages', () => {
  const appSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'App.tsx'), 'utf8');
  const authSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'AuthorizationCenter.tsx'), 'utf8');
  assert.ok(appSrc.includes("| 'approvals'"));
  assert.ok(appSrc.includes("nav === 'approvals'"));
  assert.ok(appSrc.includes("setNav('approvals')"));
  assert.ok(appSrc.includes("nav === 'biometrics'"));
  assert.ok(!appSrc.includes('page-grid'), 'non-vault pages must use single-column vertical stack');
  assert.ok(!authSrc.includes('page-grid'), 'approvals page must use single-column vertical stack');
});

test('desktop LAN approver updates state immediately and mobile supports direct IP + code pairing', () => {
  const appSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'App.tsx'), 'utf8');
  const authSrc = fs.readFileSync(path.join(DESKTOP_DIR, 'src', 'AuthorizationCenter.tsx'), 'utf8');
  assert.ok(authSrc.includes('onLanStatusChange'));
  assert.ok(appSrc.includes('onLanStatusChange={setLanApproverStatus}'));

  const repoRoot = path.resolve(DESKTOP_DIR, '..', '..');
  const iosPlist = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'ios', 'Info.plist'),
    'utf8'
  );
  assert.ok(iosPlist.includes('NSLocalNetworkUsageDescription'));
  assert.ok(iosPlist.includes('NSAllowsLocalNetworking'));
  assert.ok(iosPlist.includes('NSCameraUsageDescription'));

  const iosSwift = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'ios', 'Sources', 'SyncSettingsView.swift'),
    'utf8'
  );
  assert.ok(iosSwift.includes('hostInput'));
  assert.ok(iosSwift.includes('pairCodeInput'));
  assert.ok(iosSwift.includes('QrScannerSheet'));
  assert.ok(iosSwift.includes('AVCaptureMetadataOutput'));

  const androidGradle = fs.readFileSync(
    path.join(repoRoot, 'apps', 'mobile', 'android', 'app', 'build.gradle.kts'),
    'utf8'
  );
  assert.ok(androidGradle.includes('syncImplementation'));
  assert.ok(androidGradle.includes('com.journeyapps:zxing-android-embedded:'));
  assert.ok(
    fs.existsSync(
      path.join(
        repoRoot,
        'apps',
        'mobile',
        'android',
        'app',
        'src',
        'sync',
        'java',
        'com',
        'k0ngk0ng',
        'wirepass',
        'QrScannerHelper.kt'
      )
    )
  );
  assert.ok(
    fs.existsSync(
      path.join(
        repoRoot,
        'apps',
        'mobile',
        'android',
        'app',
        'src',
        'offline',
        'java',
        'com',
        'k0ngk0ng',
        'wirepass',
        'QrScannerHelper.kt'
      )
    )
  );

  const androidKt = fs.readFileSync(
    path.join(
      repoRoot,
      'apps',
      'mobile',
      'android',
      'app',
      'src',
      'main',
      'java',
      'com',
      'k0ngk0ng',
      'wirepass',
      'LanApproverDialog.kt'
    ),
    'utf8'
  );
  assert.ok(androidKt.includes('normalizeLanBaseUrl'));
  assert.ok(androidKt.includes('47892'));
  assert.ok(androidKt.includes('onQrScanned'));
});
