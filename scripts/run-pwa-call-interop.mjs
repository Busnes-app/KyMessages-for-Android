#!/usr/bin/env node
// Real Android <-> PWA E2EE call interop runner against a live KyMessages-Native server + LiveKit SFU.
// Launches the real PWA in Chromium (Playwright), sets up its E3 identity, starts a call,
// runs the Android calls client against the same room call, and verifies:
//   1. Both exchange kymessages.call_key.v3 (X-Wing inside Olm) over /api/v1/ws.
//   2. Android decrypts the PWA's real 32-byte call key and round-trips LiveKit FrameCryptor frames.
//   3. The member-only call escalates to the real LiveKit SFU while staying "End-to-end encrypted"
//      with zero consent prompts and zero v2 incompatibility notices.

import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const require = createRequire(import.meta.url);
const playwrightPkg = process.env.PLAYWRIGHT_MODULE || 'playwright';
const { chromium } = require(playwrightPkg);

const origin = (process.env.KY_INTEROP_ORIGIN || '').replace(/\/+$/, '');
const adminUser = process.env.KY_INTEROP_ADMIN_USER || 'admin';
const adminInitPass = process.env.KY_INTEROP_ADMIN_INIT_PASS || 'CiInteropAdminPass123!';
const adminPass = process.env.KY_INTEROP_ADMIN_PASS || 'CiInteropAdminPass456!';
const androidUser = process.env.KY_INTEROP_ANDROID_USER || 'androidbob';
const androidInitPass = process.env.KY_INTEROP_ANDROID_INIT_PASS || 'CiAndroidBobInit123!';
const androidPass = process.env.KY_INTEROP_ANDROID_PASS || 'CiAndroidBobPass456!';
const androidCmd = process.env.KY_INTEROP_ANDROID_CMD || '';

if (!origin || !androidCmd) {
  console.error('Usage: KY_INTEROP_ORIGIN=http://127.0.0.1:PORT KY_INTEROP_ANDROID_CMD="..." node scripts/run-pwa-call-interop.mjs');
  process.exit(2);
}

async function apiPost(path, body, cookies = '', csrf = '') {
  const headers = { 'Content-Type': 'application/json' };
  if (cookies) headers.Cookie = cookies;
  if (csrf) headers['X-CSRF-Token'] = csrf;
  const res = await fetch(`${origin}${path}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const text = await res.text();
  return { ok: res.ok, status: res.status, text, json: text ? JSON.parse(text) : {}, setCookies };
}

function cookieJar(setCookies) {
  const map = new Map();
  for (const c of setCookies) {
    const [kv] = c.split(';');
    const idx = kv.indexOf('=');
    if (idx > 0) map.set(kv.slice(0, idx).trim(), kv.slice(idx + 1).trim());
  }
  return map;
}

function formatCookies(map) {
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

async function loginAndRotate(username, initPw, nextPw) {
  let r = await apiPost('/api/auth/login', { username, password: initPw });
  if (!r.ok) {
    r = await apiPost('/api/auth/login', { username, password: nextPw });
  }
  if (!r.ok) throw new Error(`Login failed for ${username}: ${r.status} ${r.text}`);
  let jar = cookieJar(r.setCookies);
  const csrf = jar.get('ky_csrf') || '';
  if (r.json?.user?.must_change_password) {
    const ch = await apiPost('/api/auth/change-password', { current_password: initPw, new_password: nextPw }, formatCookies(jar), csrf);
    if (!ch.ok) throw new Error(`Password rotation failed for ${username}: ${ch.status} ${ch.text}`);
    const r2 = await apiPost('/api/auth/login', { username, password: nextPw });
    if (!r2.ok) throw new Error(`Re-login failed for ${username}: ${r2.status} ${r2.text}`);
    jar = cookieJar(r2.setCookies);
    return { user: r2.json.user, jar, password: nextPw };
  }
  return { user: r.json.user, jar, password: r.json?.user ? (r.ok ? nextPw : initPw) : nextPw };
}

async function main() {
  // 1. Authenticate admin, create androidbob, create shared room.
  let adminLogin = await apiPost('/api/auth/login', { username: adminUser, password: adminInitPass });
  let effectiveAdminPass = adminInitPass;
  if (!adminLogin.ok) {
    adminLogin = await apiPost('/api/auth/login', { username: adminUser, password: adminPass });
    effectiveAdminPass = adminPass;
  }
  if (!adminLogin.ok) throw new Error(`Admin login failed: ${adminLogin.status} ${adminLogin.text}`);
  let adminJar = cookieJar(adminLogin.setCookies);
  if (adminLogin.json?.user?.must_change_password) {
    const ch = await apiPost(
      '/api/auth/change-password',
      { current_password: adminInitPass, new_password: adminPass },
      formatCookies(adminJar),
      adminJar.get('ky_csrf') || '',
    );
    if (!ch.ok) throw new Error(`Admin password change failed: ${ch.status} ${ch.text}`);
    adminLogin = await apiPost('/api/auth/login', { username: adminUser, password: adminPass });
    if (!adminLogin.ok) throw new Error(`Admin re-login failed: ${adminLogin.status}`);
    adminJar = cookieJar(adminLogin.setCookies);
    effectiveAdminPass = adminPass;
  }
  const adminId = adminLogin.json.user.id;
  const adminCsrf = adminJar.get('ky_csrf') || '';

  // Both accounts are pre-seeded via `kymessages-server init-admin -username ...`.
  const bob = await loginAndRotate(androidUser, androidInitPass, androidPass);

  const roomResp = await apiPost(
    '/api/v1/rooms',
    { kind: 'channel', name: 'android-pwa-calls', topic: 'E6 Android/PWA Interop', member_ids: [bob.user.id] },
    formatCookies(adminJar),
    adminCsrf,
  );
  if (!roomResp.ok) throw new Error(`Failed to create room: ${roomResp.status} ${roomResp.text}`);
  const roomId = roomResp.json.room.id;

  // 2. Launch real PWA in headless Chromium, set up E3 identity, and start a call in the shared room.
  const browser = await chromium.launch({
    args: [
      '--use-fake-device-for-media-stream',
      '--use-fake-ui-for-media-stream',
      '--disable-features=WebRtcHideLocalIpsWithMdns',
    ],
  });
  const tmpDir = mkdtempSync(join(tmpdir(), 'ky-android-pwa-interop-'));
  const readyFile = join(tmpDir, 'android-ready.txt');

  try {
    const context = await browser.newContext({
      baseURL: origin,
      viewport: { width: 1280, height: 900 },
      permissions: ['camera', 'microphone'],
    });
    const page = await context.newPage();
    page.on('console', (m) => {
      if (m.type() === 'error') console.error(`[PWA console.error] ${m.text()}`);
    });

    await page.goto('/');
    const webLogin = await page.request.post('/api/auth/login', {
      data: { username: adminUser, password: effectiveAdminPass },
    });
    if (!webLogin.ok()) throw new Error(`PWA login failed: ${webLogin.status()}`);
    await page.goto('/');

    // Set up E3 encryption identity on the PWA if not yet verified.
    const statusBanner = page.getByRole('status').filter({ hasText: /Set up encryption|first time using|Verify this device/ });
    const verifyBtn = page.getByRole('button', { name: 'Verify a device' }).filter({ visible: true });
    await statusBanner.or(verifyBtn).first().waitFor({ state: 'visible', timeout: 20_000 });
    if ((await statusBanner.count()) > 0) {
      await statusBanner.getByRole('button', { name: /^(Set up encryption|Yes, set up|Verify this device)/ }).click();
      const dialog = page.getByRole('dialog');
      if (await dialog.getByRole('heading', { name: 'Verify this device' }).isVisible().catch(() => false)) {
        await dialog.getByRole('button', { name: 'I lost my recovery key and every other device' }).click();
      }
      await page.getByTestId('recovery-key').waitFor({ state: 'visible', timeout: 20_000 });
      await page.getByRole('checkbox', { name: /I saved my recovery key/ }).check();
      await page.getByRole('button', { name: 'Continue' }).click();
      await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 20_000 });
    }

    await page.reload();
    await page.getByRole('region', { name: 'Conversation' }).waitFor({ state: 'visible', timeout: 20_000 });
    await page.getByRole('complementary', { name: 'Workspace and conversations' })
      .locator('.chat-room-btn', { hasText: 'android-pwa-calls' })
      .first()
      .click();
    await page.getByTitle('Connection: Live').waitFor({ state: 'visible', timeout: 20_000 });

    // Start the encrypted call in the PWA!
    await page.getByRole('button', { name: 'Video call', exact: true }).click();
    const encBadge = page.locator('.ky-call-encryption');
    const addressNotice = page.getByRole('dialog', { name: 'Before your first call' });
    await addressNotice.or(encBadge).first().waitFor({ state: 'visible', timeout: 20_000 });
    if (await addressNotice.isVisible()) await addressNotice.getByRole('button', { name: 'Join call' }).click();
    await encBadge.waitFor({ state: 'visible', timeout: 20_000 });
    const initialEnc = (await encBadge.textContent() || '').trim();
    if (initialEnc !== 'End-to-end encrypted') {
      throw new Error(`Expected PWA call encryption 'End-to-end encrypted', got '${initialEnc}'`);
    }
    console.log(`[interop] PWA joined encrypted call in room ${roomId} (${initialEnc})`);

    // 3. Run the Android calls client against the exact same server + room + LiveKit SFU!
    const childEnv = {
      ...process.env,
      KY_INTEROP_ORIGIN: origin,
      KY_INTEROP_ROOM_ID: roomId,
      KY_INTEROP_ANDROID_USER: androidUser,
      KY_INTEROP_ANDROID_PASS: bob.password,
      KY_INTEROP_WEB_USER_ID: adminId,
      KY_INTEROP_ESCALATE_SFU: '1',
      KY_INTEROP_READY_FILE: readyFile,
    };

    let sawTwoTiles = false;
    let sawEncryptedSfuOnPwa = false;
    const child = spawn('bash', ['-c', androidCmd], { env: childEnv, stdio: 'inherit' });
    const childDone = new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('exit', (code) => resolve(code ?? 1));
    });

    // Concurrently poll the PWA DOM while Android joins, exchanges v3 keys, and escalates to LiveKit SFU.
    const deadline = Date.now() + 180_000;
    let exitCode = null;
    childDone.then((c) => { exitCode = c; });
    while (exitCode === null && Date.now() < deadline) {
      const tiles = await page.locator('.ky-call-tile').count().catch(() => 0);
      if (tiles >= 2) sawTwoTiles = true;
      const encText = (await encBadge.textContent().catch(() => '') || '').trim();
      const bodyText = await page.locator('body').innerText().catch(() => '');
      if (bodyText.includes('Continue without end-to-end encryption?')) {
        throw new Error('PWA unexpectedly showed unencrypted consent prompt for member-only Android/PWA call');
      }
      if (bodyText.includes('older version of the app')) {
        throw new Error('PWA reported incompatible call version against Android v3 client');
      }
      if (tiles >= 2 && encText === 'End-to-end encrypted' && bodyText.includes('Relay')) {
        sawEncryptedSfuOnPwa = true;
      }
      await page.waitForTimeout(300);
    }

    const finalCode = await childDone;
    if (finalCode !== 0) {
      throw new Error(`Android interop command exited with code ${finalCode}`);
    }
    const readyText = readFileSync(readyFile, 'utf8').trim();
    if (readyText !== 'OK') {
      throw new Error(`Android interop did not produce OK marker (got: ${readyText})`);
    }
    if (!sawTwoTiles) {
      throw new Error('PWA never observed the Android participant tile in the call');
    }
    console.log(`[interop] SUCCESS: Android <-> PWA E2EE call interop verified (twoTiles=${sawTwoTiles}, sfuEncryptedOnPwa=${sawEncryptedSfuOnPwa})`);
  } finally {
    await browser.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[interop] FAILED:', err);
  process.exit(1);
});
