import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  computeUpdateProgressPercent,
  formatTransferRate,
  formatUpdateProgressMeta,
  resolveUpdateStageLabel
} from '../src/updateHelpers.ts';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DESKTOP_DIR = path.resolve(TESTS_DIR, '..');
const ROOT_DIR = path.resolve(DESKTOP_DIR, '..', '..');

test('updateHelpers formats transfer rates, percentages, metadata, and bilingual stage labels', () => {
  assert.equal(formatTransferRate(0), '0 B/s');
  assert.equal(formatTransferRate(512), '512 B/s');
  assert.equal(formatTransferRate(1536), '1.5 KB/s');
  assert.equal(formatTransferRate(2 * 1024 * 1024), '2.0 MB/s');

  assert.equal(
    computeUpdateProgressPercent({
      stage: 'connecting',
      downloaded_bytes: 0,
      total_bytes: null,
      percent: null,
      speed_bytes_per_sec: 0
    }),
    null
  );
  assert.equal(
    computeUpdateProgressPercent({
      stage: 'downloading',
      downloaded_bytes: 3300000,
      total_bytes: 6600000,
      percent: 50,
      speed_bytes_per_sec: 1048576
    }),
    50
  );
  assert.equal(
    computeUpdateProgressPercent({
      stage: 'verifying',
      downloaded_bytes: 6600000,
      total_bytes: 6600000,
      percent: 100,
      speed_bytes_per_sec: 0
    }),
    100
  );

  const meta = formatUpdateProgressMeta({
    stage: 'downloading',
    downloaded_bytes: 3 * 1024 * 1024,
    total_bytes: 6 * 1024 * 1024,
    percent: 50,
    speed_bytes_per_sec: 1.5 * 1024 * 1024
  });
  assert.ok(meta.includes('3.0 MB / 6.0 MB'));
  assert.ok(meta.includes('1.5 MB/s'));
  assert.ok(meta.includes('50%'));

  assert.equal(resolveUpdateStageLabel('connecting', 'zh'), '正在连接下载节点…');
  assert.equal(resolveUpdateStageLabel('downloading', 'en'), 'Downloading update');
  assert.equal(resolveUpdateStageLabel('verifying', 'zh'), '正在校验 SHA-256…');
  assert.equal(resolveUpdateStageLabel('installing', 'en'), 'Installing update…');
});

test('updater streams chunks with progress, supports cancel, and never calls GitHub API', () => {
  const updaterRs = fs.readFileSync(
    path.join(ROOT_DIR, 'crates', 'wire-pass-sync', 'src', 'updater.rs'),
    'utf8'
  );
  assert.ok(updaterRs.includes('connect_timeout'), 'updater must set connect_timeout');
  assert.ok(updaterRs.includes('read_timeout'), 'updater must set read_timeout to prevent silent hangs');
  assert.ok(updaterRs.includes('.chunk()'), 'updater must stream chunks instead of buffering entire file');
  assert.ok(updaterRs.includes('direct_release_download_asset'), 'updater must construct direct GitHub release download URLs');
  assert.ok(!updaterRs.includes('https://api.github.com'), 'updater must never call GitHub API');

  const mainRs = fs.readFileSync(
    path.join(DESKTOP_DIR, 'src-tauri', 'src', 'main.rs'),
    'utf8'
  );
  assert.ok(mainRs.includes('cancel_app_update'), 'Tauri backend must expose cancel_app_update');
  assert.ok(mainRs.includes('wirepass-update-progress'), 'Tauri backend must emit wirepass-update-progress');

  const installFnIdx = mainRs.indexOf('async fn install_app_update(');
  assert.ok(installFnIdx >= 0, 'install_app_update must exist');
  const installFnBody = mainRs.slice(installFnIdx, installFnIdx + 12000);
  assert.ok(
    !installFnBody.includes('lock_embedded_daemon_sync('),
    'async install_app_update must never call blocking lock_embedded_daemon_sync inside Tokio runtime'
  );
  assert.ok(
    installFnBody.includes('lock_embedded_daemon_async('),
    'async install_app_update must await lock_embedded_daemon_async before spawning updater script'
  );
});
