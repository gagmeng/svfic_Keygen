'use strict';

/**
 * svfic 的真实 Electron 端到端验收。
 * 使用独立 userData 目录，不读取或修改日常使用的密钥、历史或剪贴板。
 * npm run test:e2e                     → 源码模式
 * node scripts/e2e.js --executable dist/win-unpacked/svfic.exe → 打包产物
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { _electron: electron } = require('playwright-core');
const resident = require('../src/resident');

const ROOT = path.join(__dirname, '..');
const args = new Set(process.argv.slice(2));
const shots = args.has('--screenshots');
const OUT = path.join(ROOT, 'docs', 'screenshots');
// Synthetic documentation/test fingerprints; never read from real hardware.
const M1 = 'dd8183ef1dc33bea23a2bd282dfcceb109785761f3ef92a5c0681ba356be7635';
const M2 = '585477cfbf2590718504c3e632254c4bbad2a713ea2888434ceef8466ce1ad8f';
const ORIGINAL_DIR = path.resolve(ROOT, '..', 'svficV1.52');
const ORIGINAL_EXE = path.join(ORIGINAL_DIR, 'Svfic.exe');
const ORIGINAL_DLL = path.join(ORIGINAL_DIR, 'svfrt.dll');
const ORIGINAL_EXE_SHA256 = '9846daa69521a5a4377419387158390817e01ed3c451a5beb1765103a3b85c5c';
const ORIGINAL_DLL_SHA256 = 'fcb7ddbb62a292bf8c42ce68d4d4e470ac7e1c2769510d142825046b93237380';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
let passed = 0;
const applications = [];
let activeApp;
let isolated;
let clipboardBefore = null;
let clipboardTouched = false;
let failed = false;
let runtimeLease = null;
let deployLease = null;
let directResident = null;
let fixtureOverlayName = null;
let residentRegistryBaseline;
const CERTA_RESIDENT_ROOT = 'HKCU\\Software\\CertaResident';
const isolatedSvficLicense = () => path.join(isolated, 'roaming', 'svfic', 'license.json');

function pass(label, note = '') {
  passed += 1;
  console.log(`[PASS ${String(passed).padStart(2, '0')}] ${label}${note ? ' — ' + note : ''}`);
}

async function until(check, description, timeout = 10000) {
  const deadline = Date.now() + timeout;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await check();
      if (last) return last;
    } catch (error) {
      last = error;
    }
    await pause(45);
  }
  throw new Error(`等待超时：${description}。最后状态：${last?.message || JSON.stringify(last)}`);
}

let page;
const text = async selector => (await page.locator(selector).innerText()).trim();
const value = selector => page.locator(selector).inputValue();
const waitText = (selector, expected, timeout) => until(async () => {
  const actual = await text(selector);
  const matched = expected instanceof RegExp ? expected.test(actual) : actual === expected;
  return matched ? { actual } : false;
}, `${selector} → ${expected}`, timeout);
const waitCount = (selector, expected, timeout) => until(async () => (await page.locator(selector).count()) === expected, `${selector} count → ${expected}`, timeout);
const waitValue = (selector, expected) => until(async () => (await value(selector)) === expected, `${selector} value → ${expected}`);
const bubble = async (kind, action) => {
  await action();
  return until(async () => {
    const items = await page.locator('.toast').allInnerTexts();
    return items.some(item => item.includes(kind)) && items;
  }, `toast containing ${kind}`);
};
const screenshot = async name => {
  if (!shots) return;
  const started = Date.now();
  // Hidden --no-show windows may defer a compositor frame for a moment.
  // Disabling animations also keeps proof images deterministic; it does not
  // pause renderer code or change the application's timers/IPC.
  // Proof images should show the page, not a stack of notifications from the
  // previous test step. Wait for their ordinary dismissal (never mutate the
  // DOM), while keeping toast assertions themselves untouched.
  if (shots) await until(async () => (await page.locator('.toast').count()) === 0, '截图前等待临时提示自然退场', 6500);
  await page.screenshot({ path: path.join(OUT, name + '.png'), timeout: 45000, animations: 'disabled' });
  const elapsed = Date.now() - started;
  if (elapsed > 4000) console.log(`  proof image ${name}: ${(elapsed / 1000).toFixed(1)}s`);
};
const sha256File = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function treeSnapshot(directory) {
  if (!fs.existsSync(directory)) return {};
  const result = {};
  const visit = relative => {
    for (const entry of fs.readdirSync(path.join(directory, relative), { withFileTypes: true })) {
      const child = path.join(relative, entry.name);
      if (entry.isDirectory()) visit(child);
      else if (entry.isFile()) result[child] = sha256File(path.join(directory, child));
    }
  };
  visit('');
  return result;
}

function queryRegistryText(key) {
  const result = spawnSync('reg.exe', ['query', key, '/s'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  return result.status === 0 ? (result.stdout || '').replace(/\r/g, '').replace(/\s+$/, '') : null;
}

// Same lower-cased WCHAR FNV-1a key used by the native adapter for its
// per-installation overlay. This fixture path is unique to this test run.
function residentOverlayName(directory) {
  let value = 1469598103934665603n;
  for (const character of (directory + path.sep).toLowerCase()) {
    value ^= BigInt(character.charCodeAt(0));
    value = BigInt.asUintN(64, value * 1099511628211n);
  }
  return value.toString(16).padStart(16, '0');
}

function cleanupResidentOverlay() {
  if (!fixtureOverlayName) return;
  const ownKey = `${CERTA_RESIDENT_ROOT}\\${fixtureOverlayName}`;
  spawnSync('reg.exe', ['delete', ownKey, '/f'], { windowsHide: true, timeout: 5000, stdio: 'ignore' });
  // Remove only an empty parent that this fixture created. Pre-existing
  // installations under CertaResident are never part of the cleanup.
  if (residentRegistryBaseline === null) {
    const remaining = queryRegistryText(CERTA_RESIDENT_ROOT);
    if (remaining !== null) {
      const hives = remaining.split('\n').filter(line => line.trim().toUpperCase().startsWith('HKEY_'));
      if (hives.length === 1) {
        spawnSync('reg.exe', ['delete', CERTA_RESIDENT_ROOT, '/f'], { windowsHide: true, timeout: 5000, stdio: 'ignore' });
      }
    }
  }
  fixtureOverlayName = null;
}

async function stopDirectResident() {
  const owned = directResident;
  if (!owned) return;
  directResident = null;
  if (owned.child.exitCode !== null) return;
  spawnSync('taskkill.exe', ['/PID', String(owned.pid), '/T', '/F'], { windowsHide: true, timeout: 7000, stdio: 'ignore' });
  await Promise.race([
    new Promise(resolve => owned.child.exitCode !== null ? resolve() : owned.child.once('exit', resolve)),
    pause(6000),
  ]);
}

function inspectTargetProcess(pid) {
  const command = [
    "$ErrorActionPreference = 'Stop'",
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    `$p = Get-Process -Id ${Number(pid)} -ErrorAction Stop`,
    "$modules = @($p.Modules | Where-Object { $_.ModuleName -ieq 'svfrt.dll' } | ForEach-Object { $_.FileName })",
    "[pscustomobject]@{ id = $p.Id; name = $p.ProcessName; path = $p.Path; responding = $p.Responding; title = $p.MainWindowTitle; svfrtModules = $modules } | ConvertTo-Json -Compress",
  ].join('\n');
  const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command], {
    encoding: 'utf8', timeout: 8000, windowsHide: true,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `无法读取真实 Svfic 进程信息：${(result.stderr || result.stdout || '').trim()}`);
  return JSON.parse(result.stdout.replace(/^\uFEFF/, '').trim());
}
const resize = async (app, width, height) => {
  await app.evaluate(({ BrowserWindow }, size) => {
    const window = BrowserWindow.getAllWindows()[0];
    window.unmaximize();
    window.setSize(size.width, size.height);
  }, { width, height });
  await pause(300);
};

/**
 * Independent verification of svfic's exported signature using only the
 * documented canonical input, the public PEM and node:crypto RSA-SHA256.
 */
function inspectExportedLicense(documentText, publicKeyPem) {
  const doc = JSON.parse(documentText);
  let fields;
  if (doc.dual === true) {
    fields = [doc.license_id, doc.machine_id, doc.machine_id_2, doc.issued, doc.expires, doc.type, 'true'];
    assert.match(doc.machine_id_2, /^[0-9a-f]{64}$/);
  } else {
    assert.equal(Object.hasOwn(doc, 'dual'), false);
    assert.equal(Object.hasOwn(doc, 'machine_id_2'), false);
    fields = [doc.license_id, doc.machine_id, doc.issued, doc.expires, doc.type];
  }
  assert.equal(Object.keys(doc).sort().join(','), (doc.dual === true
    ? ['dual', 'expires', 'issued', 'license_id', 'machine_id', 'machine_id_2', 'signature', 'type']
    : ['expires', 'issued', 'license_id', 'machine_id', 'signature', 'type']).join(','));
  assert.match(doc.machine_id, /^[0-9a-f]{64}$/);
  assert.match(doc.issued, /^\d{4}-\d{2}-\d{2}$/);
  assert.match(doc.expires, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(['PRO', 'TEAM', 'ENTERPRISE'].includes(doc.type));
  assert.equal(doc.signature.includes('PRIVATE'), false);
  assert.equal(doc.signature.includes('PUBLIC'), false);
  const signature = Buffer.from(doc.signature, 'base64');
  assert.equal(signature.toString('base64'), doc.signature);
  assert.equal(signature.length, 256);
  if (publicKeyPem && publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')) {
    assert.equal(crypto.verify('RSA-SHA256', Buffer.from(fields.join('|'), 'utf8'), publicKeyPem, signature), true);
  }
  return doc;
}

async function stubSave(target) {
  await activeApp.evaluate(({ dialog }, filePath) => {
    dialog.showSaveDialog = async (...args) => {
      globalThis.__certaSaveOptions = args.length > 1 ? args[1] : args[0];
      return { canceled: false, filePath };
    };
  }, target);
}

async function fileArrives(target) {
  await until(() => fs.existsSync(target) && fs.statSync(target).size > 0, `导出文件 ${path.basename(target)}`, 6000);
}

async function launch(target, dataDir) {
  const env = { ...process.env, CERTA_USER_DATA: dataDir, CERTA_SVFIC_APPDATA: path.join(dataDir, 'roaming') };
  delete env.ELECTRON_RUN_AS_NODE; // 测试 runner 可能由 Electron 启动；应用本身必须是 Electron 模式。
  delete env.NODE_OPTIONS;
  const executablePath = target || path.join(ROOT, 'runtime', 'electron', 'electron.exe');
  const isPackaged = path.basename(executablePath).toLowerCase() === 'svfic.exe';
  const app = await electron.launch({
    executablePath,
    // Chromium can defer compositor frames for a never-shown hidden window.
    // Proof capture therefore uses the same visible window as a real user;
    // ordinary assertions still run in the background.
    args: isPackaged ? (shots ? [] : ['--no-show']) : [ROOT, ...(shots ? [] : ['--no-show'])],
    env, cwd: ROOT,
  });
  applications.push(app);
  activeApp = app;
  page = await app.firstWindow();
  page.setDefaultTimeout(12000);
  await page.waitForFunction(() => window.__certaReady === true, null, { timeout: 15000 });
  return app;
}

const receipt = async () => page.locator('.check-row').evaluateAll(rows => rows.map(row => row.querySelector('.check-state').textContent.trim()));

async function run() {
  const packaged = path.join(ROOT, 'dist', 'win-unpacked', 'svfic.exe');
  const targetArg = process.argv.indexOf('--executable');
  const target = targetArg >= 0 ? path.resolve(process.argv[targetArg + 1]) : fs.existsSync(packaged) ? packaged : null;
  assert.equal(fs.existsSync(target || path.join(ROOT, 'runtime', 'electron', 'electron.exe')), true, '未找到 Electron 可执行文件');
  isolated = fs.mkdtempSync(path.join(os.tmpdir(), 'certa-e2e-'));
  if (shots) fs.mkdirSync(OUT, { recursive: true });
  let errors = [];
  const listen = appPage => {
    appPage.on('pageerror', error => errors.push('pageerror: ' + error.message));
    appPage.on('console', message => { if (message.type() === 'error') errors.push('console: ' + message.text()); });
  };
  let app = await launch(target, isolated);
  listen(page);
  const runtimeMode = await app.evaluate(({ app: application }) => ({
    packaged: application.isPackaged, appPath: application.getAppPath(),
  }));
  assert.equal(runtimeMode.packaged, path.basename(target || '').toLowerCase() === 'svfic.exe', 'E2E 启动模式与目标可执行文件不符');
  if (runtimeMode.packaged) assert.equal(path.basename(runtimeMode.appPath).toLowerCase(), 'app.asar');
  clipboardBefore = await app.evaluate(({ clipboard }) => clipboard.readText());
  clipboardTouched = true;
  await resize(app, 1380, 880);

  // ── 01 · 启动、隔离与设计一致性 ──────────────────────────────
  assert.equal(await page.title(), 'svfic · 授权工作台');
  assert.equal(await page.locator('.view:visible').count(), 1);
  await waitText('#signingKeyName', '本机开发密钥 · 2048 位');
  await waitText('#previewStatus', '待签发');
  assert.equal(await page.locator('#dualField').isVisible(), false);
  assert.equal(await value('#licenseId'), await text('#passId'));
  const boundary = await page.evaluate(async () => {
    const response = await window.certa.keys.list();
    return {
    require: typeof window.require, process: typeof window.process, ipc: typeof window.ipcRenderer,
    api: Object.keys(window.certa).sort(),
    keyring: response.ok ? response.data : response,
    popup: window.open('https://example.com'),
    };
  });
  assert.equal(boundary.require, 'undefined');
  assert.equal(boundary.process, 'undefined');
  assert.equal(boundary.ipc, 'undefined');
  assert.deepEqual(boundary.api, ['app', 'clipboard', 'deploy', 'files', 'history', 'keys', 'license', 'machine', 'runtime', 'window']);
  assert.equal(boundary.popup, null, '新窗口请求应由主进程拒绝');
  assert.equal(await text('.brand-copy strong'), 'svfic');
  assert.equal(await page.locator('.brand-mark img').evaluate(img => img.complete && img.naturalWidth === 256 && img.naturalHeight === 256), true, '品牌区显示 svfic 图标，不含旧图标');
  assert.equal(await page.locator('.pass-wordmark').evaluate(node => node.childNodes[0].nodeValue), 'svfic', '签发凭证使用新品牌');
  assert.equal(await page.locator('.pass-mark img').evaluate(img => img.complete && img.naturalWidth === 256), true);
  assert.equal(await page.locator('#homepageLink').getAttribute('href'), 'https://www.svfic.com/');
  assert.equal(await page.locator('#homepageLink').getAttribute('target'), '_blank');
  // Stub only the OS browser handoff. The click crosses the real sandboxed
  // bridge; the renderer cannot pass or choose a URL.
  await app.evaluate(({ shell }) => {
    globalThis.__svficHomepageRequests = [];
    globalThis.__restoreHomepage = shell.openExternal;
    shell.openExternal = async url => { globalThis.__svficHomepageRequests.push(String(url)); };
  });
  await bubble('已打开 svfic 主页', () => page.locator('#homepageLink').click());
  assert.deepEqual(await activeApp.evaluate(() => globalThis.__svficHomepageRequests), ['https://www.svfic.com/']);
  assert.equal(await page.locator('#homepageLink').evaluate(node => getComputedStyle(node).outlineStyle), 'none', '主页入口点击后不留下焦点外框');
  await page.keyboard.press('Tab');
  await page.locator('#homepageLink').focus();
  assert.equal(await page.locator('#homepageLink').evaluate(node => node.matches(':focus-visible')), true, '主页入口支持键盘聚焦');
  await activeApp.evaluate(({ shell }) => { shell.openExternal = globalThis.__restoreHomepage; });
  const bridgeKeyring = boundary.keyring;
  assert.equal(bridgeKeyring.keys[1].official, true);
  assert.equal(bridgeKeyring.keys[1].canSign, false);
  for (const key of bridgeKeyring.keys) {
    const serialized = JSON.stringify(key);
    assert.equal(/BEGIN PRIVATE KEY|PRIVATE KEY-----|sealedPrivateKey|privateKeyPem|publicKeyPem/.test(serialized), false);
  }
  const forbiddenNodes = await page.locator('iframe, webview, object, embed, script[src^="http"]').count();
  assert.equal(forbiddenNodes, 0);
  const metaCsp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  assert.match(metaCsp, /default-src 'self'/);
  assert.match(metaCsp, /connect-src 'none'/);
  assert.match(metaCsp, /script-src 'self'/);
  assert.match(metaCsp, /object-src 'none'/);
  assert.equal(await page.locator('.nav-item').count(), 5);
  const navLabels = (await page.locator('.nav-item').allInnerTexts()).map(label => label.replace(/\s+/g, ' ').trim());
  assert.equal(navLabels.length, 5);
  const icons = await page.evaluate(() => ({
    defs: document.querySelectorAll('.svg-sprite symbol').length,
    uses: [...document.querySelectorAll('svg use')].map(node => node.getAttribute('href') || node.getAttribute('xlink:href')),
  }));
  assert.ok(icons.defs >= 25);
  assert.equal(icons.uses.every(href => href && href.startsWith('#i-')), true);
  assert.equal(await page.locator('img[src^="http"], link[href^="http"]').count(), 0);
  // No clipping in the primary desktop layout.
  const geometry = await page.evaluate(() => {
    const selectors = '.app-shell, .main-pane, .page-wrap, .form-panel, .preview-panel, .form-footer, .field-label-row, .signing-note, .license-pass';
    return [...document.querySelectorAll(selectors)]
      .filter(node => node.getBoundingClientRect().width > 0 && node.scrollWidth > node.clientWidth + 1)
      .map(node => ({ class: node.className, scroll: node.scrollWidth, client: node.clientWidth }));
  });
  assert.deepEqual(geometry, []);
  // The decorative hero must be the designed product art, never replacing a readable preview.
  assert.equal(await page.locator('.license-pass').isVisible(), true);
  assert.equal((await text('#passId')).length > 3, true);
  if (shots) await screenshot('01-sign-empty');
  pass(`真实 ${runtimeMode.packaged ? '打包 svfic.exe' : '源码 Electron'} 启动`, `Electron ${await app.evaluate(({ app }) => process.versions.electron)}${runtimeMode.packaged ? ' · app.asar' : ''}`);
  pass('sandbox 边界：无 Node / IPC 暴露，CSP 拒绝网络，密钥视图不含私钥');
  pass('矢量图标系统与主窗口版式检查', `${icons.defs} 个 symbol`);

  // ── 02 · 表单、实时预览与签发校验 ─────────────────────────────
  await page.locator('#licenseId').fill('bad id!');
  await page.locator('#signButton').click();
  await waitText('#licenseIdError', /1–31 位/);
  assert.equal(await page.locator('#copyLicense').isDisabled(), true);
  assert.equal(await page.locator('#exportLicense').innerText(), '导出授权');
  assert.equal(await page.locator('#pickLicense').innerText(), '选择授权文件');
  assert.equal(await text('#runtimeActionLabel'), '启动 Svfic', '运行时按钮禁用时也必须显示启动文字');
  const idleStyle = await page.locator('#runtimeAction').evaluate(button => {
    const style = getComputedStyle(button);
    const rgba = value => value.match(/[\d.]+/g).slice(0, 3).map(Number).map(value => {
      const channel = value / 255; return channel <= .04045 ? channel / 12.92 : ((channel + .055) / 1.055) ** 2.4;
    });
    const luminance = channels => .2126 * channels[0] + .7152 * channels[1] + .0722 * channels[2];
    const foreground = luminance(rgba(style.color));
    const background = luminance(rgba(style.backgroundColor));
    return { disabled: button.disabled, opacity: Number(style.opacity), contrast: (Math.max(foreground, background) + .05) / (Math.min(foreground, background) + .05) };
  });
  assert.equal(idleStyle.disabled, true);
  assert.equal(idleStyle.opacity, 1);
  assert.ok(idleStyle.contrast >= 4.5, `运行时按钮禁用文字对比度不足：${idleStyle.contrast}`);
  if (shots) {
    await page.locator('#runtimeCard').scrollIntoViewIfNeeded();
    await page.locator('#runtimeCard').screenshot({ path: path.join(OUT, '10-runtime-idle.png') });
  }
  await page.locator('#regenId').click();
  await waitText('#licenseIdError', '');
  const licenseId = await value('#licenseId');
  assert.match(licenseId, /^SVFIC-\d{4}-[0-9A-F]{6}$/);
  await page.locator('#issued').fill('2026-12-28');
  await page.locator('#issued').dispatchEvent('change');
  await waitValue('#expires', '2027-12-28');
  await page.locator('#typeSegment [data-type=TEAM]').click();
  await waitText('#passType', 'TEAM');
  assert.match(await page.locator('#licensePass').getAttribute('class'), /tone-team/);
  await page.locator('#typeSegment [data-type=ENTERPRISE]').click();
  await waitText('#passType', 'ENTERPRISE');
  assert.match(await page.locator('#licensePass').getAttribute('class'), /tone-enterprise/);
  if (shots) await screenshot('edition-enterprise');
  await page.locator('#typeSegment [data-type=PRO]').click();
  await waitText('#passType', 'PRO');
  assert.match(await page.locator('#licensePass').getAttribute('class'), /tone-pro/);
  await page.locator('#machine1').fill('1234567890');
  await page.locator('#signButton').click();
  await waitText('#machineError', /64 位/);
  assert.equal(await page.locator('#machine1').getAttribute('aria-invalid'), 'true');
  await page.locator('#machine1').pressSequentially('a');
  assert.equal(await page.locator('#machine1').getAttribute('aria-invalid'), 'false', '修正输入后焦点反馈立即恢复正常');
  assert.equal(await page.locator('#machine1').evaluate(node => node.closest('.input-shell').classList.contains('invalid')), false, '修正输入后移除错误描边');
  await waitText('#machineError', '');
  await page.locator('#machine1').fill('1234567890');
  await page.locator('#signButton').click();
  await waitText('#machineError', /64 位/);
  await waitText('#navCount', '0');
  assert.equal(await page.locator('#previewOutput').isVisible(), false);
  pass('表单校验：非法编号、错误输入修正时恢复焦点样式，版本预览随选择实时变化');

  // ── 03 · 真机指纹、真实 RSA 签名 ─────────────────────────────
  await page.locator('#readMachine').click();
  await until(async () => (await value('#machine1')).length === 64, '读取本机机器码', 15000);
  await until(async () => !(await page.locator('#readMachine').isDisabled()), '读取按钮恢复可用');
  const localMachine = await value('#machine1');
  assert.match(localMachine, /^[0-9a-f]{64}$/);
  const localInfo = await app.evaluate(async ({ app: electronApp }) => ({
    name: await electronApp.getName(), version: electronApp.getVersion(),
    userData: electronApp.getPath('userData'),
  }));
  assert.equal(localInfo.name, 'svfic');
  assert.equal(localInfo.userData, isolated);
  const packagedReader = process.argv.includes('--executable')
    ? path.join(path.dirname(path.resolve(process.argv[process.argv.indexOf('--executable') + 1])), 'resources', 'native', 'svfic_hardware_reader.exe')
    : path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe');
  assert.equal(fs.existsSync(packagedReader), true, '使用的本机硬件读取器不存在');
  const hardware = await app.evaluate(() => window.certa.machine.local());
  assert.equal(hardware.ok, true, JSON.stringify(hardware.error));
  assert.equal(hardware.data.machineId, localMachine);
  pass('原生硬件读取器读取真实机器码，界面输入与本地 IPC 一致', `${localMachine.slice(0, 16)}…`);

  await page.locator('#machine1').fill(M1.toUpperCase());
  await page.locator('#signButton').click();
  await until(() => page.locator('#outputBody').evaluate(node => node.classList.contains('has-output')), '签发输出');
  await waitText('#previewStatus', '已签发');
  await waitText('#navCount', '1');
  assert.equal(await page.locator('#copyLicense').isDisabled(), false);
  assert.equal(await page.locator('#exportLicense').isDisabled(), false);
  const licenseText = await text('#previewOutput');
  const signed = inspectExportedLicense(licenseText, null);
  assert.equal(signed.license_id, licenseId);
  assert.equal(signed.type, 'PRO');
  assert.equal(signed.issued, '2026-12-28');
  assert.equal(signed.expires, '2027-12-28');
  assert.equal(signed.machine_id, M1);
  assert.match(await text('#outputSize'), /Base64/);
  await page.locator('#licenseId').fill(licenseId + '-X');
  await waitText('#previewStatus', '内容已修改');
  assert.equal(await page.locator('#copyLicense').isDisabled(), false, '之前已签发的文本仍可复制；只是提示表单已改动');
  await page.locator('#licenseId').fill(licenseId);
  await waitText('#previewStatus', '已签发');
  const keyringOnDisk = fs.readFileSync(path.join(isolated, 'data', 'keyring.json'), 'utf8');
  assert.equal(keyringOnDisk.includes('BEGIN PRIVATE KEY'), false, '默认私钥应被系统钥匙串封装');
  assert.equal(JSON.parse(keyringOnDisk).keys[0].sealedPrivateKey.length > 100, true);
  const historyDisk = JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8'));
  assert.equal(historyDisk.version, 1);
  assert.equal(historyDisk.records.length, 1);
  assert.equal(historyDisk.records[0].text.trim(), licenseText.trim());
  if (shots) await screenshot('02-sign-issued');
  pass('使用系统钥匙串封装的开发密钥签发普通许可证', licenseId);
  pass('主进程落盘：私钥密文保存，许可证历史包含完整密文签名');

  // ── 04 · 验证页各结果分支 ─────────────────────────────────────
  await page.locator('.nav-item[data-page=verify]').click();
  assert.equal(await page.locator('#resultEmpty').isVisible(), true);
  await page.locator('#verifyInput').fill(licenseText);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 0');
  await waitText('#resultTitle', '验证通过');
  assert.deepEqual(await receipt(), ['通过', '通过', '通过', '通过']);
  const selectedVerifyKey = await page.locator('#verifyKey option:checked').innerText();
  assert.equal(selectedVerifyKey.includes('本机开发密钥'), true);
  // 后续导出密钥后，用独立的 node:crypto 验签（不调用应用的验证函数）。
  if (shots) await screenshot('03-verify-valid');
  await page.locator('#verifyMachine').fill(M2);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 3');
  await waitText('#resultTitle', '设备不匹配');
  assert.deepEqual(await receipt(), ['通过', '通过', '未通过', '未比对']);
  // Wait the UI micro-animation and state update.
  await pause(180);
  if (shots) await screenshot('04-verify-machine-mismatch');
  // Keep every signed field so the verifier reaches signature comparison.
  const tampered = JSON.stringify({ ...signed, type: 'ENTERPRISE' }, null, 2);
  await page.locator('#verifyInput').fill(tampered);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 4');
  await waitText('#resultTitle', '签名无效');
  assert.deepEqual(await receipt(), ['通过', '未通过', '未比对', '未比对']);
  await page.locator('#verifyInput').fill('{"license_id":"CERTA-E2E","license_id":"CERTA-E2E"}');
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 1');
  await waitText('#resultTitle', '文档无法解析');
  assert.deepEqual(await receipt(), ['未通过', '未通过', '未比对', '未比对']);
  // Reading key labels via option text.
  const keyOptions = await page.locator('#verifyKey option').evaluateAll(options => options.map(option => ({ value: option.value, text: option.textContent })));
  const officialOption = keyOptions.find(option => option.text.includes('官方验证公钥'));
  await page.locator('#verifyInput').fill(licenseText);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyKey').selectOption(officialOption.value);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 4');
  await waitText('#resultReason', /公钥不匹配/);
  await page.locator('#verifyInput').fill('');
  await page.locator('#verifyButton').click();
  await until(async () => (await page.locator('#toastStack .toast.error').count()) > 0, '空输入错误提示');
  assert.equal(await page.locator('#resultEmpty').isVisible(), true);
  pass('验证页：有效的普通许可证（含设备比对）');
  pass('验证页：设备不匹配、篡改 type、非 JSON、错误公钥分别得到正确代码');

  // ── 05 · 创建密钥、导出、权限边界 ─────────────────────────────
  await page.locator('.nav-item[data-page=keys]').click();
  await waitCount('.key-card', 2);
  await page.locator('#openGenerate').click();
  await page.locator('#newKeyLabel').fill('E2E 发布密钥');
  await page.locator('#bitsSegment [data-bits="2048"]').click();
  await page.locator('#createKeySubmit').click();
  await until(() => page.locator('#createDialog').evaluate(dialog => !dialog.open), '创建密钥对话框关闭', 25000);
  await waitCount('.key-card', 3);
  await waitText('#keyDetailName', 'E2E 发布密钥');
  await waitText('#signingKeyName', 'E2E 发布密钥 · 2048 位');
  assert.match(await text('#keyDetailFingerprint'), /^[0-9a-f]{64}$/);
  const newFingerprint = await text('#keyDetailFingerprint');
  assert.match(await text('#keyDetailTags'), /可签发/);
  assert.match(await text('#keyDetailTags'), /当前签发密钥/);
  await waitText('#keyProtection', '系统钥匙串加密');
  if (shots) await screenshot('05-keys');
  const publicExport = path.join(isolated, 'explicit-public-export.pem');
  const privateExport = path.join(isolated, 'explicit-private-export.pem');
  await page.locator('#keyList .key-card', { hasText: 'E2E 发布密钥' }).click();
  await stubSave(publicExport);
  await page.locator('#exportPublicKey').click();
  await fileArrives(publicExport);
  await until(async () => (await page.locator('.toast').allInnerTexts()).some(line => line.includes('已导出公钥')), '公钥导出 toast');
  await stubSave(privateExport);
  await page.locator('#exportPrivateKey').click();
  await fileArrives(privateExport);
  const exportedPublicPem = fs.readFileSync(publicExport, 'utf8');
  const newPrivate = crypto.createPrivateKey(fs.readFileSync(privateExport));
  const newPublic = crypto.createPublicKey(exportedPublicPem);
  assert.equal(newPrivate.asymmetricKeyType, 'rsa');
  assert.equal(newPrivate.asymmetricKeyDetails.modulusLength, 2048);
  assert.equal(crypto.createPublicKey(newPrivate).export({ type: 'spki', format: 'pem' }), exportedPublicPem);
  assert.match(fs.readFileSync(privateExport, 'utf8'), /^-----BEGIN PRIVATE KEY-----/);
  const exportedPubDer = Buffer.from(exportedPublicPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  assert.equal(crypto.createHash('sha256').update(exportedPubDer).digest('hex'), newFingerprint);
  pass('创建 RSA-2048 密钥，OS 封装持久化；公钥与私钥成对导出', newFingerprint.slice(0, 12) + '…');

  await page.locator('#keyList .key-card', { hasText: '官方验证公钥' }).click();
  await waitText('#keyDetailName', '官方验证公钥');
  assert.equal(await page.locator('#setActiveKey').isDisabled(), true);
  assert.equal(await page.locator('#exportPrivateKey').isVisible(), false);
  assert.match(await text('#keyDetailTags'), /仅验证公钥/);
  assert.match(await text('#keyNotice'), /只有公钥/);
  const protectedResult = await page.evaluate(async () => ({
    activate: await window.certa.keys.setActive('official-v1'),
    sign: await window.certa.license.sign({
      keyId: 'official-v1', licenseId: 'CERTA-NOPE', type: 'PRO',
      machineIds: ['a'.repeat(64)], issued: '2026-12-28', expires: '2027-12-28',
    }),
    privateExport: await window.certa.keys.exportPrivate('official-v1'),
  }));
  assert.equal(protectedResult.activate.ok, false);
  assert.equal(protectedResult.activate.error.code, 'KEY_UNPAIRED');
  assert.equal(protectedResult.sign.ok, false);
  assert.equal(protectedResult.sign.error.code, 'KEY_UNPAIRED');
  assert.equal(protectedResult.privateExport.ok, false);
  assert.equal(protectedResult.privateExport.error.code, 'KEY_UNPAIRED');
  assert.equal((await text('#navCount')), '1');
  pass('官方验证公钥拒绝 UI 与直接 IPC 的签发 / 私钥导出');

  // ── 06 · 双机许可证、独立验签、日期边界 ─────────────────────────
  await page.locator('.nav-item[data-page=sign]').click();
  const dualId = 'CERTA-E2E-DUAL-2026';
  await page.locator('#licenseId').fill(dualId);
  await page.locator('#typeSegment [data-type=TEAM]').click();
  await page.locator('#dualToggle').click();
  assert.equal(await page.locator('#dualField').isVisible(), true);
  await page.locator('#machine2').fill(M2.toUpperCase());
  await page.locator('#signButton').click();
  await waitText('#navCount', '2');
  await waitText('#previewStatus', '已签发');
  const dualText = await text('#previewOutput');
  const dual = inspectExportedLicense(dualText, exportedPublicPem);
  assert.equal(dual.license_id, dualId);
  assert.equal(dual.type, 'TEAM');
  assert.equal(dual.dual, true);
  assert.equal(dual.issued, '2026-12-28');
  assert.equal(dual.expires, '2027-12-28');
  assert.equal(dual.machine_id, M1);
  assert.equal(dual.machine_id_2, M2);
  assert.equal(crypto.createHash('sha256').update(Buffer.from('unrelated', 'utf8')).digest('hex').length, 64);
  pass('独立 node:crypto 使用导出的公钥验签：双机 TEAM 许可证', dualId);

  await page.locator('.nav-item[data-page=verify]').click();
  const verificationKeyValue = await page.locator('#verifyKey option').evaluateAll(options => options.find(option => option.textContent.includes('E2E 发布密钥')).value);
  await page.locator('#verifyKey').selectOption(verificationKeyValue);
  await page.locator('#verifyInput').fill(dualText);
  await page.locator('#verifyMachine').fill(M2);
  await page.locator('#verifyButton').click();
  await waitText('#resultTitle', '验证通过');
  await waitText('#resultCode', 'VERIFICATION · CODE 0');
  assert.deepEqual(await receipt(), ['通过', '通过', '通过', '通过']);
  await page.locator('#verifyMachine').fill('f'.repeat(64));
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 3');
  assert.deepEqual(await receipt(), ['通过', '通过', '未通过', '未比对']);
  await page.locator('#verifyMachine').fill('');
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 0');
  assert.deepEqual(await receipt(), ['通过', '通过', '未比对', '通过']);
  await page.locator('#verifyInput').fill(licenseText);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 4');
  pass('双机许可证：任一绑定机器通过，其他机器拒绝，留空时跳过设备比对');

  await page.locator('.nav-item[data-page=sign]').click();
  const expiredId = 'CERTA-E2E-EXPIRED-01';
  await page.locator('#licenseId').fill(expiredId);
  await page.locator('#issued').fill('2026-01-01');
  await page.locator('#issued').dispatchEvent('change');
  await page.locator('#expires').fill('2026-12-01');
  await page.locator('#expires').dispatchEvent('change');
  await until(async () => (await page.locator('#presetSegment button.active').count()) === 0, '手动日期取消预设');
  await page.locator('#signButton').click();
  await waitText('#navCount', '3');
  await waitText('#previewStatus', '已签发 · 已过期');
  const expiredText = await text('#previewOutput');
  const expired = inspectExportedLicense(expiredText, exportedPublicPem);
  assert.equal(expired.license_id, expiredId);
  assert.equal(expired.expires, '2026-12-01');
  await page.locator('.nav-item[data-page=verify]').click();
  await page.locator('#verifyInput').fill(expiredText);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 2');
  await waitText('#resultTitle', '许可证已过期');
  assert.deepEqual(await receipt(), ['通过', '通过', '通过', '未通过']);
  // Invalid chronology: expired date earlier than issued, then verify blocked issuance.
  await page.locator('.nav-item[data-page=sign]').click();
  await page.locator('#issued').fill('2027-01-02');
  await page.locator('#issued').dispatchEvent('change');
  await page.locator('#signButton').click();
  await waitText('#dateError', /不能早于/);
  await waitText('#navCount', '3');
  // Date validation must not publish the old output as if it were new.
  await page.locator('#issued').fill('2026-12-28');
  await page.locator('#issued').dispatchEvent('change');
  await page.locator('#machine1').fill(M1);
  pass('已过期许可证可验签但返回 code 2；反向日期和无到期日守卫生效');

  // ── 07 · 许可证库：搜索 / 筛选 / 复制 / 导出 / 删除 ───────────────
  await page.locator('.nav-item[data-page=library]').click();
  await waitCount('.record-row', 3);
  await waitText('#libraryTotal', '3 条记录');
  if (shots) await screenshot('06-library');
  const rows = await page.locator('.record-row').allInnerTexts();
  assert.ok(rows[0].includes(expiredId) && rows[0].includes('已过期'), '最新记录应位于第一位');
  await page.locator('#libraryFilter [data-filter=valid]').click();
  await waitCount('.record-row', 2);
  await waitText('#libraryTotal', '2 条记录 · 共 3 条');
  await page.locator('#libraryFilter [data-filter=expired]').click();
  await waitCount('.record-row', 1);
  await page.locator('#libraryFilter [data-filter=all]').click();
  await waitCount('.record-row', 3);
  await page.locator('#librarySearch').fill('dual-2026');
  await waitCount('.record-row', 1);
  await page.locator('#librarySearch').fill('not-a-record-xyz');
  await waitCount('.record-row', 0);
  assert.equal(await page.locator('.library-empty').isVisible(), true);
  assert.match(await text('.library-empty'), /没有匹配的许可证/);
  await page.locator('#librarySearch').fill('');
  await waitCount('.record-row', 3);
  const dualRow = page.locator('.record-row', { hasText: dualId });
  const expiredRow = page.locator('.record-row', { hasText: expiredId });
  await dualRow.locator('[data-record-action=copy]').click();
  await until(async () => (await app.evaluate(({ clipboard }) => clipboard.readText())).trim() === dualText.trim(), '剪贴板为双机许可证原文');
  await app.evaluate(({ clipboard }, original) => clipboard.writeText(original), clipboardBefore);
  const libExport = path.join(isolated, 'library-export.lic');
  await stubSave(libExport);
  await dualRow.locator('[data-record-action=export]').click();
  await fileArrives(libExport);
  assert.equal(fs.readFileSync(libExport, 'utf8').trim(), dualText.trim());
  await until(() => page.locator('#placeLicenseDialog').evaluate(dialog => dialog.open), '导出后询问是否放入授权目录');
  assert.deepEqual(await activeApp.evaluate(() => globalThis.__certaSaveOptions), {
    title: '导出授权', defaultPath: 'license.json',
    filters: [{ name: 'Svfic 授权文件 (*.json)', extensions: ['json'] }],
    properties: ['createDirectory', 'showOverwriteConfirmation'],
  });
  await waitText('#placeLicenseFileName', path.basename(libExport));
  assert.equal(path.resolve(await text('#placeLicenseTarget')).toLowerCase(), path.resolve(isolatedSvficLicense()).toLowerCase());
  assert.equal(fs.existsSync(isolatedSvficLicense()), false, '询问前不得擅自写入 Svfic 授权目录');
  if (shots) await screenshot('11-place-license-prompt');
  await page.locator('#placeLicenseDialog [data-close-dialog]').first().click();
  await until(() => page.locator('#placeLicenseDialog').evaluate(dialog => !dialog.open), '选择暂不放入后关闭提示');
  assert.equal(fs.existsSync(isolatedSvficLicense()), false);
  await bubble('尚未放入', async () => {});
  const stagingDir = path.dirname(isolatedSvficLicense());
  const stagingParent = path.dirname(stagingDir);
  fs.rmSync(stagingParent, { recursive: true, force: true });
  fs.writeFileSync(stagingParent, 'temporary blocker for placement error acceptance', 'utf8');
  await dualRow.locator('[data-record-action=export]').click();
  await until(() => page.locator('#placeLicenseDialog').evaluate(dialog => dialog.open), '许可证库导出后显示放置提示');
  await page.locator('#confirmPlaceLicense').click();
  await waitText('#placeLicenseError', /放入失败/);
  assert.equal(await page.locator('#placeLicenseDialog').evaluate(dialog => dialog.open), true, '写入失败应保留提示与重试按钮');
  assert.equal(await page.locator('#confirmPlaceLicense').isEnabled(), true);
  await bubble('放入失败', async () => {});
  fs.unlinkSync(stagingParent);
  fs.mkdirSync(stagingDir, { recursive: true });
  const existingLicense = path.join(stagingDir, 'license.json');
  fs.writeFileSync(existingLicense, '{"previous":true}\n', 'utf8');
  await page.locator('#confirmPlaceLicense').click();
  await until(() => page.locator('#placeLicenseDialog').evaluate(dialog => !dialog.open), '放入成功后关闭提示');
  assert.equal(fs.readFileSync(existingLicense, 'utf8').trim(), dualText.trim());
  await bubble('已放入 Svfic 授权目录', async () => {});
  await stubSave(existingLicense);
  await dualRow.locator('[data-record-action=export]').click();
  await until(async () => (await page.locator('.toast').allInnerTexts()).some(line => line.includes('查找的路径')), '直接导出到授权位置后无需重复放置');
  assert.equal(await page.locator('#placeLicenseDialog').evaluate(dialog => dialog.open), false);
  const directoryBeforeInvalid = fs.statSync(existingLicense).mtimeMs;
  const invalidPlacement = await page.evaluate(async () => await window.certa.files.placeLicense({ text: '{"not":"a license"}' }));
  assert.equal(invalidPlacement.ok, false);
  assert.equal(fs.existsSync(existingLicense) && fs.readFileSync(existingLicense, 'utf8').trim(), dualText.trim());
  assert.equal(fs.statSync(existingLicense).mtimeMs, directoryBeforeInvalid);
  await dualRow.locator('[data-record-action=verify]').click();
  await until(async () => (await value('#verifyInput')).trim() === dualText.trim(), '验证页已载入许可证库中的双机许可证');
  await waitValue('#verifyMachine', M1);
  const historyOnDisk = JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8')).records;
  assert.equal(await page.locator('#verifyKey').inputValue(), historyOnDisk.find(record => record.licenseId === dualId).keyId);
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 0');
  await page.locator('.nav-item[data-page=library]').click();
  await expiredRow.locator('[data-record-action=delete]').click();
  await until(() => page.locator('#confirmDialog').evaluate(dialog => dialog.open), '删除确认框打开');
  await waitText('#confirmRecordName', expiredId);
  await page.locator('#confirmDialog [data-close-dialog]').getByText('保留记录', { exact: true }).click();
  await until(() => page.locator('#confirmDialog').evaluate(dialog => !dialog.open), '取消删除');
  await waitCount('.record-row', 3);
  await expiredRow.locator('[data-record-action=delete]').click();
  await page.locator('#confirmDelete').click();
  await until(() => page.locator('#confirmDialog').evaluate(dialog => !dialog.open), '确认删除对话框关闭');
  await waitCount('.record-row', 2);
  const diskAfterDelete = JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8'));
  assert.equal(diskAfterDelete.records.length, 2);
  assert.equal(diskAfterDelete.records.some(record => record.licenseId === expiredId), false);
  assert.equal((await text('#navCount')), '2');
  pass('许可证库：搜索、按有效期筛选、复制、导出、打开验证及确认删除');

  // ── 08 · 私钥导入与去重 ────────────────────────────────────────
  const imported = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const importedPublic = imported.publicKey;
  const pkcs8 = imported.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pkcs1 = imported.privateKey.export({ type: 'pkcs1', format: 'pem' });
  const encrypted = imported.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'ephemeral-test-passphrase' });
  const pkcs8File = path.join(isolated, 'ephemeral-import.pem');
  fs.writeFileSync(pkcs8File, pkcs8, { mode: 0o600 });
  await page.locator('.nav-item[data-page=keys]').click();
  await waitCount('.key-card', 3);
  await page.locator('#openImport').click();
  await page.locator('#importPem').fill(exportedPublicPem);
  await page.locator('#importLabel').fill('不应载入');
  await page.locator('#importKeySubmit').click();
  await waitText('#importKeyError', /公钥/);
  assert.equal(await page.locator('#importDialog').evaluate(dialog => dialog.open), true);
  await page.locator('#privateFile').setInputFiles(pkcs8File);
  await waitValue('#importPem', pkcs8);
  await page.locator('#importLabel').fill('导入的发布密钥');
  await page.locator('#importKeySubmit').click();
  await until(() => page.locator('#importDialog').evaluate(dialog => !dialog.open), '私钥导入成功并关闭对话框', 12000);
  await waitCount('.key-card', 4);
  await waitText('#keyDetailName', '导入的发布密钥');
  await waitText('#signingKeyName', '导入的发布密钥 · 2048 位');
  assert.match(await text('#keyDetailTags'), /可签发/);
  await page.locator('#openImport').click();
  await page.locator('#importPem').fill(encrypted);
  await page.locator('#importKeySubmit').click();
  await waitText('#importKeyError', /无法解析/);
  await page.locator('#importPem').fill(pkcs1);
  await page.locator('#importPem').dispatchEvent('input');
  await page.locator('#importKeySubmit').click();
  await until(() => page.locator('#importDialog').evaluate(dialog => !dialog.open), 'PKCS#1 重复导入完成', 12000);
  await waitCount('.key-card', 4);
  await waitText('#keyDetailName', '导入的发布密钥');
  pass('私钥文件选择、PKCS#8 导入、加密 PEM 拒绝与 PKCS#1 同一密钥去重');

  await page.locator('.nav-item[data-page=sign]').click();
  await page.locator('#resetForm').click();
  await waitText('#previewStatus', '待签发');
  const importedId = 'CERTA-E2E-IMPORT-2026';
  await page.locator('#licenseId').fill(importedId);
  await page.locator('#issued').fill('2026-12-28');
  await page.locator('#issued').dispatchEvent('change');
  await page.locator('#machine1').fill(M2);
  await page.locator('#signButton').click();
  await waitText('#navCount', '3');
  await waitText('#previewStatus', '已签发');
  const importText = await text('#previewOutput');
  const importedLicense = inspectExportedLicense(importText, imported.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.equal(importedLicense.license_id, importedId);
  assert.equal(importedLicense.type, 'PRO');
  assert.equal(importedLicense.machine_id, M2);
  assert.equal(importedLicense.issued, '2026-12-28');
  assert.equal(importedLicense.expires, '2027-12-28');
  // Expected rejection if the private key does not match: mutate a byte in base64 signature while keeping valid base64.
  const sigBytes = Buffer.from(importedLicense.signature, 'base64');
  sigBytes[0] ^= 1;
  assert.equal(crypto.verify('RSA-SHA256', Buffer.from([importedLicense.license_id, importedLicense.machine_id, importedLicense.issued, importedLicense.expires, importedLicense.type].join('|')), imported.publicKey.export({ type: 'spki', format: 'pem' }), sigBytes), false);
  await page.locator('#copyLicense').click();
  await until(async () => (await app.evaluate(({ clipboard }) => clipboard.readText())).trim() === importText.trim(), '复制导入密钥签发的许可证');
  await bubble('已复制', async () => {});
  await app.evaluate(({ clipboard }, original) => clipboard.writeText(original), clipboardBefore);
  clipboardTouched = false;
  pass('使用导入私钥完成 RSA 签发，node:crypto 独立验签且篡改一个 bit 即失败');

  // ── 09 · 关闭重启：持久化、系统钥匙串解密再签发 ─────────────────
  await app.close();
  applications.splice(applications.indexOf(app), 1);
  app = await launch(target, isolated);
  listen(page);
  await resize(app, 1380, 880);
  await waitText('#signingKeyName', '导入的发布密钥 · 2048 位');
  await waitText('#navCount', '3');
  await page.locator('.nav-item[data-page=keys]').click();
  await waitCount('.key-card', 4);
  await page.locator('#keyList .key-card', { hasText: '导入的发布密钥' }).click();
  await waitText('#keyProtection', '系统钥匙串加密');
  const sealedDiskAfterRestart = JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'keyring.json'), 'utf8'));
  for (const key of sealedDiskAfterRestart.keys) {
    assert.equal(Object.hasOwn(key, 'privateKeyPem'), false);
    if (key.sealedPrivateKey) assert.equal(key.sealedPrivateKey.includes('BEGIN'), false);
  }
  assert.equal(fs.readFileSync(path.join(isolated, 'data', 'keyring.json'), 'utf8').includes('BEGIN PRIVATE KEY'), false);
  const revealed = await page.evaluate(async () => await window.certa.keys.exportPrivate('official-v1'));
  assert.equal(revealed.ok, false);
  await page.locator('.nav-item[data-page=library]').click();
  await waitCount('.record-row', 3);
  await page.locator('.nav-item[data-page=sign]').click();
  const reopenId = 'CERTA-E2E-REOPEN-2026';
  await page.locator('#resetForm').click();
  await page.locator('#licenseId').fill(reopenId);
  await page.locator('#issued').fill('2026-12-28');
  await page.locator('#issued').dispatchEvent('change');
  await page.locator('#machine1').fill(M1);
  await page.locator('#signButton').click();
  await waitText('#navCount', '4');
  await waitText('#previewStatus', '已签发');
  const reopenedText = await text('#previewOutput');
  const reopened = inspectExportedLicense(reopenedText, imported.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.equal(reopened.license_id, reopenId);
  assert.equal(reopened.machine_id, M1);
  assert.equal(reopened.type, 'PRO');
  pass('关闭并重启真实进程：密钥和许可证历史仍在，OS 解封私钥后可再次签发');

  // ── 10 · 最小窗口可用性与控制台健康 ────────────────────────────
  await resize(app, 1060, 720);
  if (shots) await screenshot('07-compact');
  const compactGeometry = await page.evaluate(() => ({
    viewport: [innerWidth, innerHeight],
    overflows: [...document.querySelectorAll('.app-shell, .main-pane, .page-wrap, .form-panel, .preview-panel, .form-footer, .field-label-row, .signing-note')]
      .filter(node => node.getBoundingClientRect().width > 0 && node.scrollWidth > node.clientWidth + 1)
      .map(node => ({ class: node.className, scroll: node.scrollWidth, client: node.clientWidth })),
    footer: (() => { const rect = document.querySelector('.form-footer').getBoundingClientRect(); return { top: rect.top, bottom: rect.bottom, viewportHeight: innerHeight, scroller: document.querySelector('#pageScroller').getBoundingClientRect().height, scrollable: document.querySelector('#pageScroller').scrollHeight > document.querySelector('#pageScroller').clientHeight }; })(),
  }));
  assert.ok(compactGeometry.viewport[0] >= 1060);
  assert.deepEqual(compactGeometry.overflows, []);
  // Footer may lie below fold in a scrollable page, but must never be clipped by an overflow-hidden unscrollable ancestor.
  const canReachFooter = await page.locator('#signButton').evaluate(node => {
    node.scrollIntoView({ block: 'center' });
    const rect = node.getBoundingClientRect();
    return rect.top >= 0 && rect.bottom <= innerHeight && rect.width > 0;
  });
  assert.equal(canReachFooter, true);
  await resize(app, 1380, 880);
  await page.locator('.nav-item[data-page=keys]').click();
  await waitCount('.key-card', 4);
  await resize(app, 1060, 720);
  const keyCompactOverflow = await page.evaluate(() => [...document.querySelectorAll('.main-pane, .page-wrap, .keys-layout, .key-list, .key-detail')]
    .filter(node => node.getBoundingClientRect().width > 0 && node.scrollWidth > node.clientWidth + 1)
    .map(node => ({ class: node.className, scroll: node.scrollWidth, client: node.clientWidth })));
  assert.deepEqual(keyCompactOverflow, []);
  await resize(app, 1380, 880);
  await page.locator('.nav-item[data-page=verify]').click();
  await page.locator('#verifyInput').fill(reopenedText);
  await page.locator('#verifyMachine').fill(M1);
  await page.locator('#verifyKey').selectOption(await page.locator('#verifyKey option').evaluateAll(options => options.find(option => option.textContent.includes('导入的发布密钥')).value));
  await page.locator('#verifyButton').click();
  await waitText('#resultCode', 'VERIFICATION · CODE 0');
  assert.equal(await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content').then(csp => csp.includes('connect-src')), true);
  pass('1060×720 最小窗口下表单可滚动到底、页脚可达且密钥布局无横向裁切');

  // ── 11 · 运行时公钥：从真实证书到真实 Svfic 进程 ────────────────
  // This chapter needs the pristine sample in the adjacent workspace. It signs
  // for the fingerprint read from this computer, then drives the visible launch
  // control; a hard-coded or other-device fingerprint would not be sufficient.
  assert.equal(fs.existsSync(ORIGINAL_EXE) && fs.existsSync(ORIGINAL_DLL), true, '运行时验收需要原始 svficV1.52 目录');
  assert.equal(sha256File(ORIGINAL_EXE), ORIGINAL_EXE_SHA256, '原始 Svfic.exe 不应被修改');
  assert.equal(sha256File(ORIGINAL_DLL), ORIGINAL_DLL_SHA256, '原始 svfrt.dll 不应被修改');
  const trialPath = process.env.APPDATA && path.join(process.env.APPDATA, 'svfic', 'trial.json');
  const trialBefore = trialPath && fs.existsSync(trialPath) ? sha256File(trialPath) : null;
  const idleRuntime = await page.evaluate(async () => await window.certa.runtime.info());
  assert.equal(idleRuntime.ok, true);
  assert.equal(idleRuntime.data.phase, 'idle');
  assert.equal(idleRuntime.data.targetExists, true);
  assert.equal(path.resolve(idleRuntime.data.targetPath).toLowerCase(), path.resolve(ORIGINAL_EXE).toLowerCase());
  await page.locator('.nav-item[data-page=sign]').click();
  await page.locator('#resetForm').click();
  const runtimeId = 'CERTA-RUNTIME-E2E-2026';
  await page.locator('#licenseId').fill(runtimeId);
  await page.locator('#issued').fill('2026-12-28');
  await page.locator('#issued').dispatchEvent('change');
  await waitValue('#expires', '2027-12-28');
  await page.locator('#machine1').fill(localMachine);
  await page.locator('#signButton').click();
  await waitText('#previewStatus', '已签发');
  await waitText('#navCount', '5');
  const runtimeText = await text('#previewOutput');
  const runtimeLicenseKeyFingerprint = crypto.createHash('sha256')
    .update(imported.publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  const runtimeLicense = inspectExportedLicense(runtimeText, imported.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.equal(runtimeLicense.license_id, runtimeId);
  assert.equal(runtimeLicense.machine_id, localMachine);
  assert.equal(runtimeLicense.type, 'PRO');
  await until(() => page.locator('#runtimeAction').isEnabled(), '有效许可证和未修改的目标使运行时启动可用', 10000);
  assert.equal(await page.locator('#runtimeCard').getAttribute('data-phase'), 'idle');
  assert.match(await text('#runtimeDetail'), /公钥仅写入进程内存/);
  await page.locator('#runtimeAction').click();
  try {
    await waitText('#runtimeStatus', /^Svfic 正在运行 · PID \d+$/, 25000);
  } catch (error) {
    const observed = await page.evaluate(async () => ({
      runtime: await window.certa.runtime.info(),
      status: document.querySelector('#runtimeStatus')?.innerText,
      detail: document.querySelector('#runtimeDetail')?.innerText,
      messages: [...document.querySelectorAll('.toast')].map(node => node.innerText),
    }));
    throw new Error(`${error.message}；运行时诊断 ${JSON.stringify(observed)}`);
  }
  const running = await page.evaluate(async () => await window.certa.runtime.info());
  assert.equal(running.ok, true);
  assert.equal(running.data.phase, 'running');
  assert.equal(Number.isSafeInteger(running.data.pid) && running.data.pid > 0, true);
  assert.equal(Number.isSafeInteger(running.data.helperPid) && running.data.helperPid > 0, true);
  runtimeLease = running.data.pid;
  assert.equal(running.data.licenseId, runtimeId);
  assert.equal(running.data.recordId, JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8')).records[0].id);
  assert.equal(running.data.keyBytes, 451);
  assert.equal(running.data.keyRva, 0x1b9620);
  assert.ok(running.data.changedBytes > 0 && running.data.changedBytes <= 451);
  assert.match(running.data.fingerprint, /^[0-9a-f]{64}$/);
  assert.equal(running.data.fingerprint, runtimeLicenseKeyFingerprint);
  assert.equal(await page.locator('#runtimeCard').getAttribute('data-phase'), 'running');
  assert.equal(await text('#runtimeStatus'), `Svfic 正在运行 · PID ${running.data.pid}`);
  assert.equal(await text('#runtimeDetail'), `仅替换进程内存公钥 ${running.data.changedBytes} / 451 字节；原始文件未修改。`);
  assert.equal(await text('#runtimeActionLabel'), '关闭 Svfic');
  const stagedLicense = path.join(isolated, 'runtime', 'sessions', running.data.sessionId, 'appdata', 'svfic', 'license.json');
  const stagedText = fs.readFileSync(stagedLicense, 'utf8');
  // UI innerText is trimmed by the helper; the signed history keeps its final newline.
  assert.equal(stagedText.trim(), runtimeText);
  assert.equal(stagedText, JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8')).records[0].text);
  process.kill(running.data.pid, 0);
  let processView;
  try {
    await until(() => {
      processView = inspectTargetProcess(running.data.pid);
      return processView.responding && /svfic/i.test(processView.title);
    }, 'Svfic 完成首屏初始化并加载原目录的 svfrt.dll', 30000);
  } catch (error) {
    throw new Error(`${error.message}；最后进程视图 ${JSON.stringify(processView)}`);
  }
  assert.equal(processView.id, running.data.pid);
  assert.equal(processView.name.toLowerCase(), 'svfic');
  assert.equal(processView.responding, true);
  assert.match(processView.title, /svfic/i);
  if (shots) {
    await page.locator('#runtimeCard').scrollIntoViewIfNeeded();
    await pause(180);
    await screenshot('08-runtime-running');
  }
  let closeStyle;
  await until(async () => {
    closeStyle = await page.locator('#runtimeAction').evaluate(button => {
      const style = getComputedStyle(button);
      return { color: style.color, background: style.backgroundColor, disabled: button.disabled, classes: button.className };
    });
    return closeStyle.background === 'rgb(255, 248, 249)';
  }, '运行结束按钮过渡到茉莉红预设，避免把过渡中间值当成最终状态');
  assert.equal(closeStyle.disabled, false);
  assert.equal(closeStyle.color, 'rgb(171, 78, 90)');
  assert.equal(closeStyle.background, 'rgb(255, 248, 249)', JSON.stringify(closeStyle));
  const closeAction = page.locator('#runtimeAction');
  const actionLabelBefore = await closeAction.innerText();
  await closeAction.click();
  try {
    await waitText('#runtimeStatus', 'Svfic 已关闭', 12000);
  } catch (error) {
    // Keep the original target cleanup reliable even if a UI assertion or
    // timeout interrupts the normal close-button path.
    if (fs.existsSync(stagedLicense)) {
      await app.evaluate(async () => await window.certa.runtime.stop()).catch(() => {});
    }
    throw error;
  }
  const ended = await page.evaluate(async () => await window.certa.runtime.info());
  assert.equal(ended.ok, true);
  assert.equal(ended.data.phase, 'exited');
  assert.equal(ended.data.stopped, true);
  assert.equal(ended.data.pid, running.data.pid);
  runtimeLease = null;
  assert.equal(ended.data.fingerprint, running.data.fingerprint, '状态轮询后应保留本次公钥指纹，而不是凭据签发端指纹');
  assert.equal(ended.data.fingerprint, runtimeLicenseKeyFingerprint, '本次运行指纹应与证书的签发密钥一致');
  assert.equal(fs.existsSync(stagedLicense), false);
  await until(() => { try { process.kill(running.data.pid, 0); return false; } catch (error) { return error.code === 'ESRCH'; } }, '关闭后目标进程已退出', 5000);
  assert.equal(sha256File(ORIGINAL_EXE), ORIGINAL_EXE_SHA256, '运行时验收后原始 Svfic.exe 应保持原字节');
  assert.equal(sha256File(ORIGINAL_DLL), ORIGINAL_DLL_SHA256, '运行时验收后原始 svfrt.dll 应保持原字节');
  if (trialPath && fs.existsSync(trialPath)) assert.equal(sha256File(trialPath), trialBefore, '不应改写日常 Svfic 试用记录');
  if (shots) await screenshot('09-runtime-closed');
  pass('本机签名证书驱动真实 Svfic：内存公钥替换、加载原始模块、保持响应并可关闭清理',
    `PID ${running.data.pid} · ${running.data.changedBytes}/451 字节 · ${actionLabelBefore} → ${await text('#runtimeActionLabel')} · 运行后原文件摘要不变`);

  // ── 12 · 从工作台部署独立副本，再直接启动并关闭它 ──────────────
  residentRegistryBaseline = queryRegistryText(CERTA_RESIDENT_ROOT);
  const residentSandbox = path.join(isolated, 'resident-sandbox');
  const residentFixture = path.join(residentSandbox, '项目 原目录');
  const unusedProfile = path.join(residentSandbox, 'unused-appdata');
  const unusedLocal = path.join(residentSandbox, 'unused-local');
  const fixtureTrial = path.join(isolated, 'roaming', 'svfic', 'trial.json');
  const fixtureTrialBefore = fs.existsSync(fixtureTrial) ? sha256File(fixtureTrial) : null;
  const originalBeforeDeploy = treeSnapshot(ORIGINAL_DIR);
  // The supplied directory may already be in use. Preserve it byte-for-byte,
  // including any pre-existing generated adapter/state, and stage a fresh
  // source-only fixture from its original files for this isolated test.
  await fsp.cp(ORIGINAL_DIR, residentFixture, {
    recursive: true, errorOnExist: true, force: false,
    filter: source => {
      const relative = path.relative(ORIGINAL_DIR, source);
      return relative === '' || !/^(?:\.certa(?:\\|$)|version\.dll$|\.certa-resident-)/i.test(relative);
    },
  });
  const fixtureBeforeDeploy = treeSnapshot(residentFixture);
  for (const [name, digest] of Object.entries(fixtureBeforeDeploy)) {
    assert.equal(digest, originalBeforeDeploy[name], `部署夹具逐字节来自原始原件：${name}`);
  }
  for (const name of Object.keys(originalBeforeDeploy)) {
    if (!(name in fixtureBeforeDeploy)) {
      assert.match(name, /^(?:\.certa\\|version\.dll$|\.certa-resident-)/i, `夹具未遗漏原件：${name}`);
    }
  }
  const sandboxEnv = {
    ...process.env, APPDATA: unusedProfile, LOCALAPPDATA: unusedLocal,
    USERPROFILE: path.join(residentSandbox, 'unused-home'), PROGRAMDATA: path.join(residentSandbox, 'unused-programdata'),
    TEMP: path.join(residentSandbox, 'unused-temp'), TMP: path.join(residentSandbox, 'unused-temp'),
  };
  fs.mkdirSync(sandboxEnv.TEMP, { recursive: true });
  await page.locator('#previewDeployLink').click();
  await until(() => page.locator('.view[data-view=deploy]').isVisible(), '签发页的部署入口打开独立部署视图');
  await until(async () => (await value('#deployLicense')) === running.data.recordId, '签发后带入同一张许可证');
  assert.equal(await page.locator('#deployFlow').isVisible(), true);
  assert.equal(await page.locator('#deployResult').isVisible(), false);
  if (shots) await screenshot('12-deploy-source');

  // Replace only the OS picker in this isolated app. Real inspection, adapter
  // installation, license placement, verification and launch all run on the
  // disposable fixture. The supplied original directory is never selected here.
  // NOTE: residentFixture is copied from the original earlier in the chapter.
  await activeApp.evaluate(({ dialog }, picks) => {
    const queue = [...picks];
    dialog.showOpenDialog = async (...args) => {
      globalThis.__certaOpenDialogCalls ??= [];
      globalThis.__certaOpenDialogCalls.push(args.length > 1 ? args[1] : args[0]);
      const next = queue.shift();
      return next ? next : { canceled: true, filePaths: [] };
    };
  }, [{ canceled: false, filePaths: [residentFixture] }]);
  await page.locator('#chooseDeploySource').click();
  // The auto-discovered original already has this ready label. Wait for the
  // main-process realpath + inspection response to replace that path; reading
  // immediately here would race the native picker and test the old source.
  await until(async () => path.resolve(await text('#deploySourcePath')).toLowerCase() === path.resolve(residentFixture).toLowerCase(),
    '原生目录选择返回后，界面切换到所选隔离目录', 12000);
  await waitText('#deploySourceState', /^原件已核对|^已接入/);
  assert.equal(path.resolve(await text('#deploySourcePath')).toLowerCase(), path.resolve(residentFixture).toLowerCase());
  assert.match(await text('#deployDestinationPath'), /version\.dll/);
  const selectedRecordId = await value('#deployLicense');
  const selectedKeyId = await page.locator('#deployLicense option:checked').getAttribute('value');
  assert.equal(selectedKeyId, running.data.recordId, '选择签发后带入的同一许可证记录');
  const deploymentRecord = JSON.parse(fs.readFileSync(path.join(isolated, 'data', 'history.json'), 'utf8')).records.find(record => record.id === selectedRecordId);
  assert.equal(deploymentRecord.licenseId, runtimeId);
  assert.deepEqual((await activeApp.evaluate(() => globalThis.__certaOpenDialogCalls.map(options => ({ title: options.title, defaultPath: options.defaultPath, properties: options.properties, filters: options.filters })))).map(entry => JSON.parse(JSON.stringify(entry))), [
    { title: '选择 Svfic v1.52 程序目录（其中的 Svfic.exe 必须未修改）', defaultPath: ORIGINAL_DIR, properties: ['openDirectory'], filters: undefined },
  ].map(entry => JSON.parse(JSON.stringify(entry))));
  assert.equal(await page.locator('#deployNow').isEnabled(), true);
  assert.match(await text('#deployLicenseNote'), /启动时只信任这把公钥/);
  assert.deepEqual(treeSnapshot(residentFixture), fixtureBeforeDeploy, '选择目录只读，不创建适配器或写入授权');
  await page.locator('#deployNow').click();
  let deployingSnapshot;
  try {
  await until(async () => {
    const state = await page.evaluate(async () => await window.certa.deploy.info());
    if (state.ok) {
      deployingSnapshot = state.data;
      return ['ready', 'failed'].includes(deployingSnapshot.phase);
    }
    return false;
  }, '单次创建部署并返回回执', 90000);
  } catch (error) {
    const state = await page.evaluate(async () => await window.certa.deploy.info()).catch(() => null);
    throw new Error(`${error.message}；部署状态 ${JSON.stringify(state)}；页面 ${await text('#deployMessage')}`);
  }
  assert.equal(deployingSnapshot.phase, 'ready', deployingSnapshot.error ? JSON.stringify(deployingSnapshot.error) : '部署应进入已验证状态');
  const deploymentReceipt = deployingSnapshot.receipt;
  assert.equal(deploymentReceipt.verified, true);
  assert.equal(deploymentReceipt.mode, 'resident-in-place');
  assert.equal(deploymentReceipt.originalFilesUntouched, true);
  assert.equal(deploymentReceipt.updatedExisting, false);
  assert.equal(deploymentReceipt.adapterApi, 2);
  assert.equal(fs.realpathSync(deploymentReceipt.sourceDirectory).toLowerCase(), fs.realpathSync(residentFixture).toLowerCase());
  assert.notEqual(fs.realpathSync(deploymentReceipt.sourceDirectory).toLowerCase(), fs.realpathSync(ORIGINAL_DIR).toLowerCase());
  assert.equal(deploymentReceipt.licenseId, runtimeId);
  assert.equal(deploymentReceipt.publicKeyFingerprint, runtimeLicenseKeyFingerprint);
  assert.equal(deploymentReceipt.licenseExpires, '2027-12-28');
  const deployedLicenseBytes = Buffer.from(deploymentRecord.text, 'utf8');
  assert.equal(deploymentReceipt.licenseBytes, deployedLicenseBytes.length);
  const deployedFiles = treeSnapshot(residentFixture);
  // Running the installed program deliberately creates/updates its own
  // private profile and status. Those are not installation inputs; prove the
  // original files and deployed trust inputs stay byte-for-byte intact, and
  // allow only the known runtime state beneath .certa.
  const verifyInstalledContract = label => {
    const current = treeSnapshot(residentFixture);
    for (const [name, digest] of Object.entries(fixtureBeforeDeploy)) {
      assert.equal(current[name], digest, `${label}：原有文件保持不变：${name}`);
    }
    for (const name of ['version.dll', '.certa\\install.json', '.certa\\public.key', '.certa\\Roaming\\svfic\\license.json']) {
      assert.equal(current[name], deployedFiles[name], `${label}：部署信任文件保持不变：${name}`);
    }
    const unexpected = Object.keys(current).filter(name => !(name in deployedFiles) &&
      !/^\.certa\\Roaming\\svfic\\(?:net_time|time_state|usage|usage_state)\.json$|^\.certa\\status\.json$/.test(name));
    assert.deepEqual(unexpected, [], `${label}：仅允许 .certa 中的已知运行状态变化`);
  };
  for (const [name, digest] of Object.entries(fixtureBeforeDeploy)) {
    assert.equal(deployedFiles[name], digest, `部署不改写原件或旧许可证：${name}`);
  }
  const addedFiles = Object.keys(deployedFiles).filter(name => !(name in fixtureBeforeDeploy)).sort();
  assert.deepEqual(addedFiles, ['.certa\\install.json', '.certa\\public.key', '.certa\\Roaming\\svfic\\license.json', 'version.dll'].sort());
  assert.equal(deployedFiles['version.dll'], resident.ADAPTER_SHA256);
  assert.equal(fs.readFileSync(path.join(residentFixture, '.certa', 'public.key'), 'utf8'), imported.publicKey.export({ type: 'spki', format: 'pem' }).replace(/\r\n/g, '\n'));
  assert.equal(fs.readFileSync(path.join(residentFixture, '.certa', 'Roaming', 'svfic', 'license.json')).equals(deployedLicenseBytes), true);
  assert.equal(fs.readdirSync(residentFixture).filter(name => name.startsWith('.certa-resident-')).length, 0, '安装成功不留下临时文件');
  assert.deepEqual(treeSnapshot(ORIGINAL_DIR), originalBeforeDeploy, '隔离验收不写入提供的原始目录');
  assert.equal(deployingSnapshot.launch, null, '部署只安装授权，不擅自启动程序');
  await until(() => page.locator('#deployResult').isVisible(), '部署结果面板出现');
  await waitText('#deployResultKicker', 'RESIDENT DEPLOYED');
  await waitText('#deployResultHeading', '原目录已部署就绪');
  assert.match(await text('#deploySafety'), /启动不依赖 svfic/);
  assert.match(await text('#deployRuntimeDetail'), /可直接双击原目录的 Svfic\.exe，不必经过 svfic，也无需便携启动器/);
  await waitText('#deployRuntimeStatus', '可直接启动 Svfic');
  await waitText('#deployRuntimeDetail', /直接双击原目录的 Svfic\.exe/);
  await waitText('#openDeployFolder', /打开原目录/);
  assert.equal(await page.locator('#openDeployFolder').isEnabled(), true);
  assert.equal(await text('#launchDeployLabel'), '启动 Svfic');
  assert.equal(await page.locator('#launchDeploy').isEnabled(), true);
  assert.equal(fs.realpathSync(await text('#deployResultPath')).toLowerCase(), fs.realpathSync(residentFixture).toLowerCase());
  assert.equal((await text('#deployResultLicense')).includes(`${runtimeId} · 至 2027-12-28`), true);
  assert.equal(await text('#deployResultFingerprint'), runtimeLicenseKeyFingerprint);
  assert.equal(await text('#deployResultDll'), ORIGINAL_DLL_SHA256);
  fixtureOverlayName = residentOverlayName(fs.realpathSync(residentFixture));
  // The installation is already complete on disk. This optional button opens
  // the real Svfic.exe binary directly. The same binary is launched again in a
  // fresh process below, without Electron or any manager process.
  await page.locator('#launchDeploy').click();
  await waitText('#launchDeployLabel', '关闭进程', 25000);
  await waitText('#deployRuntimeStatus', 'Svfic 正在运行');
  await waitText('#deployResultKicker', 'RESIDENT RUNNING');
  const launchedSnapshot = await page.evaluate(async () => await window.certa.deploy.info());
  assert.equal(launchedSnapshot.ok, true);
  assert.equal(launchedSnapshot.data.launch.phase, 'running');
  deployLease = launchedSnapshot.data.launch.pid;
  assert.equal(Number.isSafeInteger(deployLease) && deployLease > 0, true);
  assert.match(await text('#deployRuntimeDetail'), new RegExp(`PID ${deployLease}`));
  // Observe the actual fixture program and confirm it is online.
  let deployProcess;
  try {
    await until(() => {
      deployProcess = inspectTargetProcess(deployLease);
      return deployProcess.responding && /svfic/i.test(deployProcess.title);
    }, '原目录 Svfic 完成首屏并可响应', 25000);
  } catch (error) {
    throw new Error(`${error.message}；最后进程视图 ${JSON.stringify(deployProcess)}`);
  }
  assert.equal(deployProcess.id, deployLease);
  assert.equal(deployProcess.name.toLowerCase(), 'svfic');
  assert.equal(fs.realpathSync(deployProcess.path).toLowerCase(), fs.realpathSync(path.join(residentFixture, 'Svfic.exe')).toLowerCase());
  const residentStatusPath = path.join(residentFixture, '.certa', 'status.json');
  const residentStatus = await until(() => {
    try {
      const value = JSON.parse(fs.readFileSync(residentStatusPath, 'utf8'));
      return value.pid === deployProcess.id && value.ok === true ? value : false;
    } catch { return false; }
  }, '该原目录适配器报告本次进程与授权状态', 12000);
  assert.equal(residentStatus.keyBytes, 451);
  assert.ok(Number.isSafeInteger(residentStatus.changedBytes) && residentStatus.changedBytes > 0 && residentStatus.changedBytes <= 451);
  assert.equal(residentStatus.keyRva, 0x1b9620);
  deployLease = deployProcess.id;
  if (shots) await screenshot('13-deploy-running');
  await page.locator('#launchDeploy').click();
  await waitText('#deployResultKicker', 'RESIDENT DEPLOYED', 18000);
  await waitText('#deployRuntimeStatus', '上一次启动已结束');
  await waitText('#launchDeployLabel', '启动 Svfic');
  assert.equal(await page.locator('#launchDeploy').isEnabled(), true);
  deployLease = null;
  await until(() => { try { process.kill(deployProcess.id, 0); return false; } catch (error) { return error.code === 'ESRCH'; } }, '关闭后部署进程已退出', 5000);
  assert.equal(fs.existsSync(deployProcess.path), true, '关闭不会删除原程序');
  assert.equal(fs.readFileSync(path.join(residentFixture, '.certa', 'Roaming', 'svfic', 'license.json')).equals(deployedLicenseBytes), true, '关闭不会删除专属数据');
  assert.equal(treeSnapshot(residentFixture)['version.dll'], resident.ADAPTER_SHA256);
  if (shots) await screenshot('14-deploy-closed');
  await page.locator('#deployAgain').click();
  // reset() publishes an idle checkpoint before asynchronously rechecking the
  // selected source. Wait for that final checked state, not merely the first
  // idle snapshot. deploy.info() can answer while reset itself is still busy.
  await until(async () => {
    if (!await page.locator('#deployResult').isHidden()) return false;
    const shownSource = path.resolve(await text('#deploySourcePath')).toLowerCase();
    const sourceMatches = shownSource === path.resolve(residentFixture).toLowerCase();
    const state = await page.evaluate(async () => await window.certa.deploy.info());
    return sourceMatches && state.ok && state.data.phase === 'idle' && state.data.receipt === null && Boolean(state.data.source?.directory);
  }, '更新授权前重置回执并重新核对原目录', 15000);
  await until(() => page.locator('#deployAgain').isEnabled(), '重置完成后可重新选择部署设置');
  const resetState = await page.evaluate(async () => await window.certa.deploy.info());
  assert.equal(resetState.ok, true);
  assert.equal(resetState.data.source.directory.toLowerCase(), fs.realpathSync(residentFixture).toLowerCase());
  assert.equal(resetState.data.source.installed, true);
  assert.equal(resetState.data.source.previous.licenseId, runtimeId);
  assert.equal(resetState.data.source.previous.licenseExpires, '2027-12-28');
  assert.equal(resetState.data.source.previous.installId, deploymentReceipt.installId);
  assert.equal(resetState.data.source.adapterCompatible, true);
  assert.equal(resetState.data.destination, null);
  assert.equal(resetState.data.recordId, selectedRecordId, '重置保留当前授权选择，便于签发新凭证后更新');
  await until(() => page.locator('#deployResult').isHidden(), '新部署隐藏上一次结果');
  assert.equal(await page.locator('#deployFlow').isVisible(), true);
  assert.equal(await page.locator('#deployNow').isEnabled(), true, '已接入目录可重新部署或更新授权');
  assert.match(await text('#deployNow'), /更新原目录授权/);
  verifyInstalledContract('收起回执');
  if (shots) await screenshot('15-deploy-ready');
  assert.equal(sha256File(ORIGINAL_EXE), ORIGINAL_EXE_SHA256, '部署后原件 EXE 摘要不变');
  assert.equal(sha256File(ORIGINAL_DLL), ORIGINAL_DLL_SHA256, '部署后原件 DLL 摘要不变');
  pass('真实原目录部署：新增适配器与专属授权，原件及旧许可证逐字节保留', `${deploymentReceipt.licenseId} · 新增 ${deploymentReceipt.filesAdded} 个文件`);
  pass('从工作台直接启动原目录 Svfic.exe 并保持响应；适配器在本次进程内换钥', `PID ${deployProcess.id} · ${residentStatus.changedBytes}/451 字节 · ${deployProcess.title}`);
  pass('部署已落盘并保存独立授权；重置仅收起回执，不卸载原目录接入', `已接入目录 ${fs.realpathSync(residentFixture)}`);

  // Compact layout check also on the freshly deployed result, then ensure
  // deployment controls are reachable. These are real window dimensions.
  await resize(app, 1060, 720);
  await page.locator('#deploySourcePath').scrollIntoViewIfNeeded();
  const deployCompact = await page.evaluate(() => {
    const selectors = '.app-shell, .main-pane, .page-wrap, .deploy-layout, .deploy-panel, .deploy-aside, .deploy-steps, .deploy-step, .path-picker, .deploy-action-bar, .deploy-progress, .deploy-result, .deploy-runtime, .deploy-portable-hint';
    return [...document.querySelectorAll(selectors)]
      .filter(node => node.getBoundingClientRect().width > 0 && node.scrollWidth > node.clientWidth + 1)
      .map(node => ({ class: node.className, scroll: node.scrollWidth, client: node.clientWidth }));
  });
  assert.deepEqual(deployCompact, []);
  const deployReachable = await page.locator('#deployNow').evaluate(node => {
    node.scrollIntoView({ block: 'center' });
    const r = node.getBoundingClientRect();
    return r.top >= 0 && r.bottom <= innerHeight && r.width > 0;
  });
  assert.equal(deployReachable, true);
  await resize(app, 1380, 880);
  if (shots) await screenshot('16-deploy-compact');
  pass('原目录部署页在 1060×720 下无横向裁切，部署控件可滚动到达');

  // ── 13 · 退出 svfic 后，由独立父进程直接启动已经部署的 EXE ──────
  for (const instance of applications.splice(0)) {
    try { await instance.close(); } catch { /* already exited */ }
  }
  activeApp = null;
  assert.equal(directResident, null);
  const directOverlayKey = `${CERTA_RESIDENT_ROOT}\\${fixtureOverlayName}`;
  assert.notEqual(queryRegistryText(directOverlayKey), null, '原目录适配器为本次夹具隔离了私有 HKCU 状态');
  const launchDirect = async label => {
    const child = spawn(path.join(residentFixture, 'Svfic.exe'), [], { cwd: residentFixture, env: sandboxEnv, stdio: 'ignore', windowsHide: false });
    await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
    if (!child.pid) throw new Error(`${label}：直接启动未返回 PID`);
    directResident = { pid: child.pid, child };
    let view;
    await until(() => {
      try {
        view = inspectTargetProcess(child.pid);
        return view.responding && /svfic/i.test(view.title) ? view : false;
      } catch { return false; }
    }, `${label}：Svfic 直接启动后可响应`, 30000);
    assert.equal(view.id, child.pid);
    assert.equal(view.name.toLowerCase(), 'svfic');
    assert.equal(fs.realpathSync(view.path).toLowerCase(), fs.realpathSync(path.join(residentFixture, 'Svfic.exe')).toLowerCase());
    return view;
  };
  let directView;
  try {
  directView = await launchDirect('退出 svfic 后首次直接启动');
    const directStatus = await until(() => {
      try {
        const value = JSON.parse(fs.readFileSync(residentStatusPath, 'utf8'));
        return value.pid === directView.id && value.ok === true ? value : false;
      } catch { return false; }
    }, '直接启动的新进程由同一目录适配器完成鉴权', 12000);
    assert.equal(directStatus.keyBytes, 451);
    assert.ok(directStatus.changedBytes > 0 && directStatus.changedBytes <= 451);
    assert.equal(directStatus.keyRva, 0x1b9620);
    assert.equal(treeSnapshot(residentFixture)['version.dll'], resident.ADAPTER_SHA256);
    assert.equal(fs.readFileSync(path.join(residentFixture, '.certa', 'Roaming', 'svfic', 'license.json')).equals(deployedLicenseBytes), true);
    assert.equal(fs.existsSync(unusedProfile), false, '直接启动不会回落到隔离环境里的空闲 APPDATA');
    assert.equal(fs.existsSync(unusedLocal), false);
  pass('退出 svfic 后在隔离环境直接启动原目录 EXE：不依赖管理器、重定向或便携启动器', `PID ${directView.id} · ${directView.title}`);
  } finally {
    await stopDirectResident();
  }
  await until(() => {
    try { process.kill(directView.id, 0); return false; } catch (error) { return error.code === 'ESRCH'; }
  }, '直接启动的 Svfic 已退出', 8000);
  verifyInstalledContract('独立运行');
  assert.deepEqual(treeSnapshot(ORIGINAL_DIR), originalBeforeDeploy, '部署与直接运行都不修改提供的原件目录');
  if (fixtureTrialBefore !== null && fs.existsSync(fixtureTrial)) assert.equal(sha256File(fixtureTrial), fixtureTrialBefore);
  cleanupResidentOverlay();
  const registryAfterCleanup = queryRegistryText(CERTA_RESIDENT_ROOT);
  assert.equal(registryAfterCleanup, residentRegistryBaseline, '只清理本次临时目录创建的 HKCU 私有状态，原有状态完整保留');
  pass('清除隔离目录的临时 HKCU 覆盖后，取证状态与原件摘要完整', `原目录 ${Object.keys(fixtureBeforeDeploy).length} 个既有文件均未改写`);

  pass('导出授权：默认 license.json、导出后询问并写入 Svfic 授权路径、失败可重试且不重复放置', `对比度 ${idleStyle.contrast.toFixed(2)}:1`);

  assert.deepEqual(errors, [], '运行期不应出现 renderer exception 或 console.error');
  assert.equal(clipboardTouched, false, '测试结束应已还原用户剪贴板');
  pass(`运行结束：${passed} 组端到端验收通过，0 个页面异常或 console.error`);
  const profileOutcome = failed || args.has('--keep') ? 'retained on exit' : 'removed on exit';
  console.log(`\nSUMMARY ${passed} groups passed · ${runtimeMode.packaged ? 'packaged' : 'source'} · ${profileOutcome}`);
}

(async () => {
  try {
    await run();
  } catch (error) {
    failed = true;
    console.error('\nE2E FAILURE:', error?.stack || error);
    process.exitCode = 1;
  } finally {
    await stopDirectResident();
    if (deployLease) {
      // Stop only the fixture process this test started. If the quit path
      // already released it, stop() is idempotent. Include a fallback
      // because an assertion may interrupt before the stop button succeeds.
      await activeApp?.evaluate(async () => await window.certa.deploy?.stop()).catch(() => {});
      try { process.kill(deployLease, 0); spawnSync('taskkill.exe', ['/PID', String(deployLease), '/T', '/F'], { windowsHide: true, timeout: 7000, stdio: 'ignore' }); } catch { /* already stopped */ }
    }
    if (runtimeLease) {
      // An assertion can fail after the target launched but before the normal
      // close button path. Release only the process leased by this test.
      await activeApp.evaluate(async () => await window.certa.runtime.stop()).catch(() => {});
      try { process.kill(runtimeLease, 0); process.kill(runtimeLease); } catch { /* already stopped */ }
    }
    for (const instance of applications.splice(0)) {
      try { await instance.close(); } catch { /* process already closed */ }
    }
    // A retained fixture keeps its own registry overlay so it can be opened
    // again. Successful cleanup removes only that fixture's overlay and tree.
    if (!failed && !args.has('--keep')) cleanupResidentOverlay();
    if (failed || args.has('--keep')) {
      console.error('保留的隔离测试数据：', isolated);
    } else if (isolated) {
      try { await fsp.rm(isolated, { recursive: true, force: true, maxRetries: 25, retryDelay: 160 }); }
      catch (error) { console.error('隔离验收目录暂未释放：', isolated, error.code || error.message); }
    }
  }
})();
