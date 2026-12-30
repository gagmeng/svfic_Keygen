'use strict';

/**
 * Real NSIS setup/uninstall smoke for Windows x64. Uses an isolated per-user
 * install root (no existing installation, profile or registry store touched).
 * Usage:
 *   npm run verify:installer
 *   node scripts/test-installer.js --setup path/to/svfic-Setup-1.0.1-x64.exe
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { hashFile, walkFiles } = require('./build.js');
const { SETUP_NAME, verifyInstallerRelease } = require('./installer.js');
const { readLocalHardware } = require('../src/core/machine.js');

const ROOT = path.join(__dirname, '..');
const DIST = path.join(ROOT, 'dist');
const UNPACKED = path.join(DIST, 'win-unpacked');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const quiet = [];
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function check(label, detail = '') {
  console.log(`[INSTALL ${String(quiet.length + 1).padStart(2, '0')}] ${label}${detail ? ` — ${detail}` : ''}`);
  quiet.push(label);
}

function powershell(script, env = {}, timeout = 25000) {
  return spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    cwd: ROOT, encoding: 'utf8', windowsHide: true, timeout, maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, ...env },
  });
}

function queryRegistry() {
  const result = powershell([
    '$ErrorActionPreference = "Stop"',
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '$key = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Svfic"',
    'if (Test-Path -LiteralPath $key) { return Get-ItemProperty -LiteralPath $key | Select-Object DisplayName,DisplayVersion,Publisher,DisplayIcon,InstallLocation,UninstallString,QuietUninstallString,EstimatedSize,NoModify,NoRepair | ConvertTo-Json -Compress }',
    '"absent"',
  ].join('\n'));
  assert.equal(result.status, 0, `读取隔离卸载入口失败：${(result.stderr || result.stdout || '').trim()}`);
  const out = result.stdout.replace(/^\uFEFF/, '').trim();
  return out === 'absent' ? null : JSON.parse(out);
}

function canonicalPath(file) {
  return fs.realpathSync.native(path.resolve(file));
}

function samePath(left, right) {
  return canonicalPath(left).toLowerCase() === canonicalPath(right).toLowerCase();
}

function registeredProcess(installDir) {
  const result = powershell([
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '$ErrorActionPreference = "Stop"',
    '$rows = @(Get-CimInstance Win32_Process -Filter "Name = \'svfic.exe\'" | Where-Object ExecutablePath | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress)',
    'if ($rows.Count -gt 0) { $rows[0] }',
  ].join('\n'));
  assert.equal(result.status, 0, `读取测试进程失败：${(result.stderr || result.stdout || '').trim()}`);
  const text = result.stdout.replace(/^\uFEFF/, '').trim();
  if (!text) return '';
  const rows = JSON.parse(text.startsWith('[') ? text : `[${text}]`);
  const owned = rows.find(row => samePath(path.dirname(row.ExecutablePath), installDir));
  return owned ? String(owned.ProcessId) : '';
}

function processAlive(pid) {
  if (!pid) return false;
  try { process.kill(Number(pid), 0); return true; } catch (error) { if (error.code === 'ESRCH') return false; throw error; }
}

async function stopOwnedProcess(pid) {
  if (!processAlive(pid)) return true;
  try { process.kill(Number(pid)); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  for (let retry = 0; retry < 30; retry += 1) {
    if (!processAlive(pid)) return true;
    await sleep(250);
  }
  return false;
}

function runSetup(setup, args, env, label, timeout = 120000) {
  const result = spawnSync(setup, args, { cwd: DIST, env: { ...process.env, ...env }, encoding: 'utf8', windowsHide: true, timeout, maxBuffer: 2 * 1024 * 1024 });
  assert.equal(result.error, undefined, `${label}无法启动：${result.error && result.error.message}`);
  assert.equal(result.status, 0, `${label}退出码 ${result.status}：${result.stderr || result.stdout || ''}`);
  return result;
}

async function verifyRunningApp(exe, isolatedProfile, installDir) {
  let app;
  try {
    const env = { ...process.env, CERTA_USER_DATA: isolatedProfile };
    delete env.ELECTRON_RUN_AS_NODE;
    delete env.NODE_OPTIONS;
    app = await require('playwright-core')._electron.launch({ executablePath: exe, args: ['--no-show'], cwd: installDir, env });
    const page = await app.firstWindow();
    page.setDefaultTimeout(12000);
    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(error.message));
    await page.waitForFunction(() => window.__certaReady === true, null, { timeout: 15000 });
    await page.waitForFunction(() => document.querySelector('#signingKeyName').textContent.includes('本机开发密钥'));
    const info = await app.evaluate(({ app: application }) => ({
      name: application.getName(), version: application.getVersion(), packaged: application.isPackaged,
      appPath: application.getAppPath(), userData: application.getPath('userData'), exe: application.getPath('exe'), pid: process.pid,
    }));
    assert.equal(info.name, 'svfic');
    assert.equal(info.version, pkg.version);
    assert.equal(info.packaged, true);
    assert.equal(path.basename(info.appPath).toLowerCase(), 'app.asar');
    assert.equal(samePath(info.exe, exe), true, '运行中的 EXE 与已安装路径不一致');
    assert.equal(samePath(info.userData, isolatedProfile), true, '运行中的用户配置目录与隔离目录不一致');
    assert.equal(await page.title(), 'svfic · 授权工作台');
    assert.equal((await page.locator('#versionText').innerText()).trim(), `v${pkg.version}`);
    assert.equal(fs.existsSync(path.join(isolatedProfile, 'data', 'keyring.json')), true, '隔离配置未创建开发密钥');
    const localMachine = await page.evaluate(() => window.certa.machine.local());
    assert.equal(localMachine.ok, true, JSON.stringify(localMachine.error));
    assert.deepEqual(localMachine.data, await readLocalHardware(), '安装后的读取器指纹与直接调用不一致');
    assert.match(localMachine.data.machineId, /^[0-9a-f]{64}$/);
    assert.deepEqual(pageErrors, []);
    const handle = app;
    app = null;
    return { application: handle, info, pid: info.pid };
  } catch (error) {
    if (app) await app.close().catch(() => {});
    throw error;
  }
}

function fileManifest(dir) {
  const manifest = new Map();
  for (const relative of walkFiles(dir)) {
    const file = path.join(dir, ...relative.split('/'));
    if (relative === 'uninst.exe' || relative === 'svfic-install.marker') continue;
    manifest.set(relative, hashFile(file));
  }
  return manifest;
}

function assertIncludes(payload, installed) {
  for (const [relative, digest] of payload) assert.equal(installed.get(relative), digest, `安装文件缺失或哈希不符：${relative}`);
}

function shortcut(link) {
  // WScript.Shell's shortcut reader fails to load non-ASCII filenames in some
  // locales (for example "卸载 svfic.lnk" on an en-US runner). Read an ASCII
  // temporary copy of the existing LNK, preserving its target and metadata.
  // Keep the temporary copy out of the user's Start Menu. Some filesystems
  // continue holding a newly written LNK briefly after its reader exits.
  const stagingDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certa-shortcut-check-'));
  const staging = path.join(stagingDir, 'shortcut-check.lnk');
  fs.copyFileSync(link, staging, fs.constants.COPYFILE_EXCL);
  try {
    const result = powershell([
      '$ErrorActionPreference = "Stop"',
      '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
      '$s = New-Object -ComObject WScript.Shell',
      '$shortcut = $s.CreateShortcut($env:SvficTestShortcut)',
      '[pscustomobject]@{ TargetPath=$shortcut.TargetPath; IconLocation=$shortcut.IconLocation; WorkingDirectory=$shortcut.WorkingDirectory } | ConvertTo-Json -Compress',
    ].join('\n'), { SvficTestShortcut: staging });
    assert.equal(result.status, 0, `读取快捷方式失败：${(result.stderr || result.stdout || '').trim()}`);
    return JSON.parse(result.stdout.replace(/^\uFEFF/, '').trim());
  } finally {
    fs.rmSync(stagingDir, { recursive: true, force: true, maxRetries: 40, retryDelay: 150 });
  }
}

function assertShortcut(link, exe, installDir, label) {
  assert.equal(fs.existsSync(link), true, `${label}快捷方式缺失`);
  const entry = shortcut(link);
  const resolved = file => {
    try { return canonicalPath(file); } catch (error) { return `<${error.code || error.message}> ${file}`; }
  };
  assert.equal(samePath(entry.TargetPath, exe), true, `${label}快捷方式目标不一致：target=${JSON.stringify(entry.TargetPath)} canonical=${JSON.stringify(resolved(entry.TargetPath))} expected=${JSON.stringify(resolved(exe))}`);
  if (entry.WorkingDirectory) assert.equal(samePath(entry.WorkingDirectory, installDir), true, `${label}快捷方式起始位置不一致：${JSON.stringify(entry.WorkingDirectory)} vs ${JSON.stringify(resolved(installDir))}`);
}

async function main() {
  assert.equal(process.platform, 'win32', '安装器验收仅支持 Windows');
  assert.equal(process.arch, 'x64', '安装器验收仅支持 x64 Node.js');
  const args = process.argv.slice(2);
  const specialFolders = powershell('[Console]::Write(([Environment]::GetFolderPath("Desktop")) + "`n" + ([Environment]::GetFolderPath("Programs")))');
  assert.equal(specialFolders.status, 0, '无法读取当前用户快捷方式目录');
  const [desktopFolder, startMenuFolder] = specialFolders.stdout.replace(/^\uFEFF/, '').trim().split(/\r?\n/);
  assert.ok(desktopFolder && startMenuFolder, '当前用户快捷方式目录为空');
  const paths = {
    desktop: path.join(desktopFolder, 'svfic.lnk'),
    startApp: path.join(startMenuFolder, 'svfic', 'svfic.lnk'),
    startUninstall: path.join(startMenuFolder, 'svfic', '卸载 svfic.lnk'),
  };
  const release = JSON.parse(fs.readFileSync(path.join(DIST, 'release.json'), 'utf8'));
  let setup = verifyInstallerRelease(release);
  if (args.includes('--setup')) {
    const value = args[args.indexOf('--setup') + 1];
    assert(value && args[args.indexOf('--setup') + 1] !== '--setup', '--setup 需要 EXE 路径');
    setup = path.resolve(value);
    assert(fs.existsSync(setup), `安装包不存在：${setup}`);
  }
  assert.equal(args.filter(arg => arg === '--setup').length <= 1, true);
  // NSIS has one per-user registration key and shortcut names. Do not run
  // this destructive round trip on a machine where a real installation exists;
  // a clean CI runner and our first local verification satisfy this guard.
  if (queryRegistry() || fs.existsSync(paths.desktop) || fs.existsSync(path.join(startMenuFolder, 'svfic')) || fs.existsSync(path.join(process.env.LOCALAPPDATA, 'Programs', 'svfic'))) {
    console.log('INSTALLER VERIFY SKIPPED · 当前用户已有 svfic 安装或注册信息，拒绝覆盖日常环境');
    return;
  }
  const token = `certa-install-${process.pid}-${Date.now()}`;
  const root = path.join(os.tmpdir(), token);
  const installDir = path.join(root, 'svfic');
  const isolatedProfile = path.join(root, 'profile');
  const foreignDir = path.join(root, 'foreign');
  let startedPid = '';
  let app;
  let succeeded = false;
  try {
    fs.mkdirSync(isolatedProfile, { recursive: true });
    fs.writeFileSync(path.join(isolatedProfile, 'sentinel.txt'), 'preserve the profile during uninstall\n', 'utf8');
    fs.mkdirSync(foreignDir, { recursive: true });
    const foreignFile = path.join(foreignDir, 'user-notes.txt');
    fs.writeFileSync(foreignFile, 'must not be installed over or removed\n', 'utf8');
    // A temporary isolated test executable should not overwrite any app.
    const foreignAttempt = spawnSync(setup, ['/S', `/D=${foreignDir}`], { cwd: DIST, windowsHide: true, timeout: 30000 });
    assert.equal(foreignAttempt.status, 17, '非 svfic 目录静默安装应以 Exit 17 拒绝');
    assert.equal(fs.readFileSync(foreignFile, 'utf8'), 'must not be installed over or removed\n');
    assert.equal(queryRegistry(), null);
    check('拒绝覆盖含其他文件的目录');

    runSetup(setup, ['/S', `/D=${installDir}`], {}, '静默安装');
    assert.equal(fs.existsSync(path.join(installDir, 'svfic.exe')), true);
    const manifest = fileManifest(UNPACKED);
    const installed = fileManifest(installDir);
    assertIncludes(manifest, installed);
    assert.equal(installed.size, manifest.size, '安装结果存在额外或缺失的发布文件');
    assert.equal(fs.readFileSync(path.join(installDir, 'svfic-install.marker'), 'utf8').trim(), 'svfic-installer-owned-v1');
    const reg = queryRegistry();
    assert.equal(reg.DisplayName, `svfic ${pkg.version}`);
    assert.equal(reg.DisplayVersion, pkg.version);
    assert.equal(samePath(reg.InstallLocation, installDir), true);
    assert.equal(samePath(reg.DisplayIcon, path.join(installDir, 'svfic.exe')), true);
    assert.equal(reg.UninstallString.trim(), `"${path.join(installDir, 'uninst.exe')}"`);
    assert.equal(reg.QuietUninstallString.trim(), `"${path.join(installDir, 'uninst.exe')}" /S`);
    assert.equal(reg.NoModify, 1);
    assert.equal(reg.NoRepair, 1);
    assertShortcut(paths.desktop, path.join(installDir, 'svfic.exe'), installDir, '桌面');
    assertShortcut(paths.startApp, path.join(installDir, 'svfic.exe'), installDir, '开始菜单');
    assertShortcut(paths.startUninstall, path.join(installDir, 'uninst.exe'), installDir, '卸载入口');
    check('静默安装写入逐文件一致的程序、开始菜单、桌面与卸载注册表项');

    // Use a temporary isolated profile for the installed executable. No
    // production signing-key store or live target is opened.
    const launched = await verifyRunningApp(path.join(installDir, 'svfic.exe'), isolatedProfile, installDir);
    app = launched.application;
    const installedInfo = launched.info;
    startedPid = String(app.process ? app.process().pid : launched.pid);
    const ownedPid = registeredProcess(installDir);
    assert.ok(ownedPid, '已安装程序进程未由测试安装目录启动');
    assert.equal(processAlive(startedPid), true);
    assert.equal(samePath(installedInfo.exe, path.join(installDir, 'svfic.exe')), true);
    assert.equal(processAlive(startedPid), true);
    check('已安装 EXE 真实启动、页面就绪，并在隔离目录创建签发密钥', `PID ${ownedPid}`);

    // While the installed process is alive, setup and uninstall must leave it
    // and its files untouched. Closing our own app then allows both to proceed.
    const blockedSetup = spawnSync(setup, ['/S', `/D=${installDir}`], { cwd: DIST, windowsHide: true, timeout: 30000 });
    assert.notEqual(blockedSetup.status, 0, '安装程序不应覆盖正在运行的已安装程序');
    const blockedUninstall = spawnSync(path.join(installDir, 'uninst.exe'), ['/S', `_?=${installDir}`], { cwd: DIST, windowsHide: true, timeout: 30000 });
    assert.notEqual(blockedUninstall.status, 0, '卸载程序不应移除正在运行的已安装程序');
    assert.equal(fs.existsSync(path.join(installDir, 'svfic.exe')), true);
    assert.equal(processAlive(startedPid), true, '安装/卸载守卫不应终止运行中的应用');
    assert.equal(registeredProcess(installDir), ownedPid, '应用或安装目录状态被守卫改变');
    check('程序运行时安装器与卸载器均拒绝覆盖，用户应用保持运行');
    await app.close();
    app = null;
    assert.equal(await stopOwnedProcess(startedPid), true, '测试应用未退出');

    // Reinstall over our owned directory, then remove the extra marker so the
    // installed uninstaller is exercised for a second, clean install cycle.
    runSetup(setup, ['/S', `/D=${installDir}`], {}, '覆盖升级测试');
    const upgraded = fileManifest(installDir);
    assertIncludes(manifest, upgraded);
    assert.equal(fs.readFileSync(path.join(isolatedProfile, 'sentinel.txt'), 'utf8'), 'preserve the profile during uninstall\n');
    const uninstaller = path.join(installDir, 'uninst.exe');
    assert.equal(fs.existsSync(uninstaller), true);
    // Use the same command shape as QuietUninstallString. NSIS copies its
    // uninstaller to TEMP to let the real uninstaller remove its own folder;
    // the synchronous parent returns before the spawned copy finishes.
    runSetup(uninstaller, ['/S'], {}, '静默卸载');
    for (let retry = 0; retry < 40 && fs.existsSync(installDir); retry += 1) await sleep(250);
    assert.equal(fs.existsSync(installDir), false, '卸载后安装目录仍存在');
    assert.equal(queryRegistry(), null, '卸载后注册表残留');
    assert.equal(fs.readFileSync(path.join(isolatedProfile, 'sentinel.txt'), 'utf8'), 'preserve the profile during uninstall\n');
    assert.equal(fs.readFileSync(foreignFile, 'utf8'), 'must not be installed over or removed\n');
    check('覆盖升级与静默卸载：程序文件清除，独立配置和外来文件保留');

    // The registry entry and NSIS marker are per user. This test does not
    // assume fixed shortcut filenames beyond the ones the script installs.
    assert.equal(fs.existsSync(paths.desktop), false, '卸载后桌面快捷方式残留');
    assert.equal(fs.existsSync(path.join(startMenuFolder, 'svfic')), false, '卸载后开始菜单目录残留');
    succeeded = true;
    console.log(`\nINSTALLER VERIFY OK · ${quiet.length} 项检查通过（真实 NSIS 安装/启动/卸载）`);
  } finally {
    if (app) await app.close().catch(() => {});
    if (startedPid) await stopOwnedProcess(startedPid).catch(() => {});
    if (!succeeded) {
      // Only clean up artifacts which the marker proves were created by this
      // smoke run. Never remove an unrelated directory or a real installation.
      if (fs.existsSync(path.join(installDir, 'svfic-install.marker'))) {
        spawnSync(path.join(installDir, 'uninst.exe'), ['/S', `_?=${installDir}`], { cwd: DIST, windowsHide: true, timeout: 30000 });
        await sleep(1000);
      }
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(`\nINSTALLER VERIFY FAILED: ${error.stack || error.message}`); process.exitCode = 1; });
