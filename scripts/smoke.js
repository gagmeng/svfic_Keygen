'use strict';

/**
 * Release integrity check + a short real-process smoke test.
 * `npm run verify -- --static-only` skips Playwright and only inspects artifacts.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { hashBuffer, hashFile, resolveAsar, readArchiveIndex, readPackedFile } = require('./build.js');
const { SETUP_NAME, verifyInstallerRelease } = require('./installer.js');
const { readLocalHardware } = require('../src/core/machine.js');

const ROOT = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const DIST = path.join(ROOT, 'dist');
const UNPACKED = path.join(DIST, 'win-unpacked');
const exe = path.join(UNPACKED, 'svfic.exe');
const archive = path.join(UNPACKED, 'resources', 'app.asar');
let checks = 0;

function pass(label, detail = '') {
  checks += 1;
  console.log(`[VERIFY ${String(checks).padStart(2, '0')}] ${label}${detail ? ` — ${detail}` : ''}`);
}

function metadata(file) {
  const script = [
    '$ErrorActionPreference = "Stop"',
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    'Add-Type -AssemblyName System.Drawing',
    '$vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($env:CERTA_CHECK_EXE)',
    '$icon = [System.Drawing.Icon]::ExtractAssociatedIcon($env:CERTA_CHECK_EXE)',
    'if ($null -eq $icon) { throw "未读取到嵌入图标" }',
    '$bmp = $icon.ToBitmap()',
    '$stream = New-Object System.IO.MemoryStream',
    '$bmp.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)',
    '$bytes = $stream.ToArray()',
    '[pscustomobject]@{ fileDescription=$vi.FileDescription; companyName=$vi.CompanyName; productName=$vi.ProductName; originalFilename=$vi.OriginalFilename; fileVersion=$vi.FileVersion; productVersion=$vi.ProductVersion; iconWidth=$bmp.Width; iconHeight=$bmp.Height; iconBase64=[Convert]::ToBase64String($bytes) } | ConvertTo-Json -Compress',
  ].join('\n');
  const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8', windowsHide: true, env: { ...process.env, CERTA_CHECK_EXE: file }, maxBuffer: 4 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `读取 EXE 资源失败：${(result.stderr || result.stdout || '').trim()}`);
  return JSON.parse(result.stdout.replace(/^\uFEFF/, '').trim());
}

function verifyStatic() {
  const release = JSON.parse(fs.readFileSync(path.join(DIST, 'release.json'), 'utf8'));
  assert.equal(release.product, 'svfic');
  assert.equal(release.version, pkg.version);
  assert.equal(release.signed, false);
  assert.equal(fs.existsSync(exe), true);
  assert.equal(fs.existsSync(path.join(UNPACKED, 'resources', 'default_app.asar')), false);
  assert.equal(fs.existsSync(path.join(UNPACKED, 'resources', 'app')), false);
  pass('打包目录、入口与资源布局');

  const bytes = fs.readFileSync(exe);
  assert.equal(bytes.subarray(0, 2).toString('ascii'), 'MZ');
  const pe = bytes.readUInt32LE(0x3c);
  assert.equal(bytes.subarray(pe, pe + 4).toString('ascii'), 'PE\0\0');
  assert.equal(bytes.readUInt16LE(pe + 4), 0x8664, 'PE Machine 应为 AMD64');
  assert.equal(bytes.readUInt16LE(pe + 24), 0x20b, '应使用 PE32+ 可选头');
  assert.equal(bytes.readUInt16LE(pe + 24 + 68), 2, 'Subsystem 应为 Windows GUI');
  assert.equal((bytes.readUInt16LE(pe + 22) & 0x0002) !== 0, true);
  assert.equal(hashFile(exe), release.checksums['win-unpacked/svfic.exe']);
  pass('PE32+ / AMD64 / Windows GUI 与可执行文件 SHA-256');

  const reader = path.join(UNPACKED, ...release.hardware.file.split('/'));
  assert.equal(fs.statSync(reader).size, release.hardware.bytes);
  assert.equal(hashFile(reader), release.hardware.sha256);
  assert.equal(hashFile(reader), release.checksums[`win-unpacked/${release.hardware.file}`]);
  assert.equal(hashFile(reader), hashFile(path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe')));
  pass('原生硬件读取器随发布目录交付，且与发布清单摘要一致');

  const info = metadata(exe);
  assert.equal(info.productName, 'svfic');
  assert.equal(info.fileDescription, 'svfic · 授权工作台');
  assert.equal(info.companyName, 'svfic');
  assert.equal(info.originalFilename, 'svfic.exe');
  const numeric = version => version.split('.').map(Number).concat([0, 0, 0, 0]).slice(0, 4).join('.');
  assert.equal(numeric(info.fileVersion), numeric(pkg.version));
  assert.equal(numeric(info.productVersion), numeric(pkg.version));
  assert.ok(info.iconWidth >= 16 && info.iconHeight >= 16);
  const icon = Buffer.from(info.iconBase64, 'base64');
  assert.equal(icon.subarray(1, 4).toString('ascii'), 'PNG');
  pass('Windows 资源：图标、产品名称与文件版本', `icon ${info.iconWidth}×${info.iconHeight}, sha256 ${hashBuffer(icon).slice(0, 12)}…`);

  const { api: asar } = resolveAsar();
  const index = readArchiveIndex(archive);
  const entries = index.entries.map(entry => entry.path);
  assert.equal(index.headerSize, asar.getRawHeader(archive).headerSize);
  const packedByPath = new Map(index.entries.map(entry => [entry.path, entry]));
  const expected = ['assets/app-icon.png', ...release.archive.files.map(item => item.path)];
  assert.deepEqual(entries, [...new Set(expected)].sort());
  for (const item of release.archive.files) {
    assert.ok(!/(^|\/)(keyring|history)\.json$/i.test(item.path));
    const packed = readPackedFile(archive, index.headerSize, packedByPath.get(item.path));
    assert.equal(hashBuffer(packed), item.sha256, `归档哈希不符：${item.path}`);
    const source = path.join(ROOT, ...item.path.split('/'));
    assert.equal(hashBuffer(fs.readFileSync(source)), item.sha256, `源码与归档不符：${item.path}`);
  }
  const packedPkg = JSON.parse(readPackedFile(archive, index.headerSize, packedByPath.get('package.json')).toString('utf8'));
  assert.equal(packedPkg.main, 'src/main.js');
  assert.equal(packedPkg.version, pkg.version);
  assert.equal(hashFile(archive), release.archive.sha256);
  pass('app.asar 白名单、逐文件哈希及与源码一致性', `${release.archive.files.length} 个文件`);

  const zip = path.join(DIST, release.portable.file);
  assert.equal(fs.statSync(zip).size, release.portable.bytes);
  assert.equal(hashFile(zip), release.portable.sha256);
  const sums = fs.readFileSync(path.join(DIST, 'SHA256SUMS.txt'), 'utf8').trim().split(/\r?\n/);
  for (const [file, digest] of Object.entries(release.checksums)) {
    assert.ok(sums.includes(`${digest}  ${file}`), `SHA256SUMS 缺少 ${file}`);
    assert.equal(hashFile(path.join(DIST, ...file.split('/'))), digest, `校验和文件不符：${file}`);
  }
  pass('便携 ZIP、release.json 与 SHA256SUMS 一致', `${(fs.statSync(zip).size / 1048576).toFixed(1)} MiB`);
  const setup = verifyInstallerRelease(release);
  assert.ok(sums.includes(`${release.installer.sha256}  ${SETUP_NAME}`), 'SHA256SUMS 缺少安装器');
  const setupBytes = fs.readFileSync(setup);
  assert.equal(setupBytes.subarray(0, 2).toString('ascii'), 'MZ');
  const setupPe = setupBytes.readUInt32LE(0x3c);
  assert.equal(setupBytes.subarray(setupPe, setupPe + 4).toString('ascii'), 'PE\0\0');
  assert.equal(setupBytes.readUInt16LE(setupPe + 4), 0x14c, 'NSIS 安装器应为编译后的 PE32 引导程序');
  const setupInfo = metadata(setup);
  assert.equal(setupInfo.productName, 'svfic');
  assert.equal(setupInfo.fileDescription, `svfic ${pkg.version} installer`);
  assert.equal(numeric(setupInfo.fileVersion), numeric(pkg.version));
  assert.ok(setupInfo.iconWidth >= 16 && setupInfo.iconHeight >= 16);
  pass('安装器 PE 资源、图标、大小与 release.json / SHA256SUMS 一致', `${(fs.statSync(setup).size / 1048576).toFixed(1)} MiB`);
  return release;
}

async function verifyRuntime(release) {
  let electron;
  try {
    ({ _electron: electron } = require('playwright-core'));
  } catch {
    throw new Error('真实进程冒烟需要开发依赖 playwright-core（不随便携版分发）。');
  }
  const isolated = fs.mkdtempSync(path.join(os.tmpdir(), 'certa-verify-'));
  let app;
  try {
    const env = { ...process.env, CERTA_USER_DATA: isolated };
    delete env.ELECTRON_RUN_AS_NODE;
    delete env.NODE_OPTIONS;
    app = await electron.launch({ executablePath: exe, args: ['--no-show'], cwd: ROOT, env });
    const page = await app.firstWindow();
    page.setDefaultTimeout(12000);
    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(error.message));
    await page.waitForFunction(() => window.__certaReady === true, null, { timeout: 15000 });
    const info = await app.evaluate(({ app: application }) => ({
      name: application.getName(), version: application.getVersion(), packaged: application.isPackaged,
      appPath: application.getAppPath(), userData: application.getPath('userData'), electron: process.versions.electron,
    }));
    assert.equal(info.name, 'svfic');
    assert.equal(info.version, pkg.version);
    assert.equal(info.packaged, true);
    assert.equal(path.basename(info.appPath).toLowerCase(), 'app.asar');
    assert.equal(path.resolve(info.userData).toLowerCase(), path.resolve(isolated).toLowerCase());
    assert.equal(info.electron, release.electron);
    assert.equal(await page.title(), 'svfic · 授权工作台');
    assert.equal((await page.locator('#versionText').innerText()).trim(), `v${pkg.version}`);
    await page.waitForFunction(() => document.querySelector('#signingKeyName').textContent.includes('本机开发密钥'));
    const boundary = await page.evaluate(async () => ({
      require: typeof window.require, process: typeof window.process,
      bridge: Object.keys(window.certa).sort(), info: await window.certa.app.info(),
    }));
    assert.equal(boundary.require, 'undefined');
    assert.equal(boundary.process, 'undefined');
    assert.deepEqual(boundary.bridge, ['app', 'clipboard', 'deploy', 'files', 'history', 'keys', 'license', 'machine', 'runtime', 'window']);
    const response = await boundary.info;
    assert.equal(response.ok, true);
    assert.equal(response.data.version, pkg.version);
    assert.equal(response.data.name, 'svfic');
    const localMachine = await page.evaluate(() => window.certa.machine.local());
    const expectedMachine = await readLocalHardware();
    assert.equal(localMachine.ok, true, JSON.stringify(localMachine.error));
    assert.deepEqual(localMachine.data, expectedMachine);
    assert.match(localMachine.data.machineId, /^[0-9a-f]{64}$/);
    pass('打包 EXE 通过随附读取器读取真实机器码，指纹与直接调用一致', localMachine.data.machineId.slice(0, 16) + '…');
    assert.equal(await page.locator('#homepageLink').getAttribute('href'), 'https://www.svfic.com/');
    assert.equal(await page.locator('.brand-mark img').evaluate(img => img.complete && img.naturalWidth === 256), true);
    assert.equal(await page.locator('.brand-copy strong').innerText(), 'svfic');
    assert.deepEqual(pageErrors, []);
    pass('打包 EXE 真实启动：Electron 版本、产品名、隔离配置与 preload 边界', `Electron ${info.electron}`);
    pass('渲染页面就绪、版本显示正确且自动创建本机开发密钥', '未使用日常配置目录');
    pass('产品名、官方 svfic 图标与主页入口', 'https://www.svfic.com/');
  } finally {
    if (app) await app.close().catch(() => {});
    fs.rmSync(isolated, { recursive: true, force: true });
  }
}

(async () => {
  try {
    const release = verifyStatic();
    if (process.argv.includes('--static-only')) {
      console.log(`\nVERIFY OK · ${checks} 项静态校验通过（未启动应用）`);
    } else {
      await verifyRuntime(release);
      console.log(`\nVERIFY OK · ${checks} 项检查通过，包含打包 EXE 真实启动`);
    }
  } catch (error) {
    console.error(`\nVERIFY FAILED: ${error.stack || error.message}`);
    process.exitCode = 1;
  }
})();
