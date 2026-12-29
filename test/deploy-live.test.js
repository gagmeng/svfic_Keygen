'use strict';

// Real-process acceptance for an in-place deployment. The test uses a fresh
// fixture copy so running it never installs into the user's Svfic folder.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createKeyPair } = require('../src/core/keys');
const { signLicense } = require('../src/core/license');
const { runtimePublicKey } = require('../src/core/runtime');
const { readLocalHardware } = require('../src/core/machine');
const { DeployError } = require('../src/deploy');
const resident = require('../src/resident');

const ROOT = path.join(__dirname, '..');
const ORIGINAL = path.resolve(ROOT, '..', 'svficV1.52');
const CAN_RUN = process.platform === 'win32' && process.arch === 'x64' && fs.existsSync(path.join(ORIGINAL, 'Svfic.exe'));
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const fileHash = name => hash(fs.readFileSync(name));

function treeSnapshot(directory) {
  const result = {};
  const visit = relative => {
    for (const entry of fs.readdirSync(path.join(directory, relative), { withFileTypes: true })) {
      const child = path.join(relative, entry.name);
      if (entry.isDirectory()) visit(child);
      else if (entry.isFile()) result[child] = fileHash(path.join(directory, child));
    }
  };
  visit('');
  return result;
}

function inspectProcess(pid) {
  const script = [
    "$ErrorActionPreference='Stop'",
    '[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)',
    `$p=Get-Process -Id ${Number(pid)} -ErrorAction Stop`,
    "$m=@($p.Modules | Where-Object { $_.ModuleName -ieq 'version.dll' -or $_.ModuleName -ieq 'svfrt.dll' } | ForEach-Object { $_.FileName })",
    "[pscustomobject]@{id=$p.Id;name=$p.ProcessName;path=$p.Path;title=$p.MainWindowTitle;responding=$p.Responding;modules=$m}|ConvertTo-Json -Compress",
  ].join('\n');
  const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    encoding: 'utf8', timeout: 9000, windowsHide: true,
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return JSON.parse(result.stdout.replace(/^\uFEFF/, '').trim());
}

function registrySnapshot() {
  const result = spawnSync('reg.exe', ['query', 'HKCU\\Software\\svfic', '/s'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  return { status: result.status, value: result.status === 0 ? (result.stdout || '').replace(/\r/g, '') : '' };
}

test('真实原目录模型：原件逐字节不变，更新可回滚，随后原 EXE 独立启动并响应', { skip: !CAN_RUN, timeout: 110000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'certa-resident-live-'));
  const probeRoot = path.join(root, '中文 测试·突破');
  const fixture = path.join(probeRoot, '安装 原目录');
  const outsideRoaming = path.join(probeRoot, 'unused-roaming'), outsideLocal = path.join(probeRoot, 'unused-local');
  const beforeOriginal = treeSnapshot(ORIGINAL);
  const originalRoaming = path.join(process.env.APPDATA || '', 'svfic');
  const realProfile = fs.existsSync(originalRoaming) ? treeSnapshot(originalRoaming) : null;
  const registryBefore = registrySnapshot();
  let handle, installed = false, overlayName = null;
  t.after(async () => {
    if (handle) { try { await handle.stop({ timeoutMs: 8000 }); } catch { /* diagnostic retention below */ } }
    if (overlayName) spawnSync('reg.exe', ['delete', `HKCU\\Software\\${overlayName}`, '/f'], { windowsHide: true, timeout: 5000 });
    try { await fsp.rm(root, { recursive: true, force: true, maxRetries: 24, retryDelay: 130 }); }
    catch (error) { console.error(`保留隔离测试目录供检查：${root} (${error.code || error.message})`); }
  });
  // The supplied source directory can already contain an installation's own
  // adapter/state. Never change or remove it; stage only the original inputs
  // for this disposable fixture, then verify the supplied directory is intact.
  await fsp.cp(ORIGINAL, fixture, {
    recursive: true, errorOnExist: true, force: false,
    filter: source => {
      const relative = path.relative(ORIGINAL, source);
      return relative === '' || !/^(?:\.certa(?:\\|$)|version\.dll$|\.certa-resident-)/i.test(relative);
    },
  });
  const pristine = treeSnapshot(fixture);
  for (const [name, digest] of Object.entries(pristine)) {
    assert.equal(digest, beforeOriginal[name], `fixture starts from the exact supplied original: ${name}`);
  }
  assert.equal('version.dll' in pristine, false);
  assert.equal('.certa\\public.key' in pristine, false);

  const pair = createKeyPair();
  assert.match(pair.privateKeyPem, /PRIVATE KEY/);
  const key = runtimePublicKey(pair.privateKeyPem);
  const hardware = await readLocalHardware();
  const license = signLicense({
    licenseId: 'CERTA-RESIDENT-LIVE', type: 'ENTERPRISE', issued: '2026-12-29', expires: '2099-12-31', machineIds: [hardware.machineId],
  }, pair.privateKeyPem);
  const stages = [];
  const receipt = await resident.installInPlace({ sourceDirectory: fixture, publicKeyPem: key.pem, licenseText: license.text }, {
    now: new Date('2026-12-29T06:00:00Z'), machineId: hardware.machineId, onProgress: event => stages.push(event.stage),
  });
  installed = true;
  overlayName = 'CertaResident\\' + (() => {
    // Same lower-cased WCHAR FNV-1a path key as the native adapter.
    let value = 1469598103934665603n;
    for (const text of (receipt.sourceDirectory + path.sep).toLowerCase()) {
      value ^= BigInt(text.charCodeAt(0));
      value = BigInt.asUintN(64, value * 1099511628211n);
    }
    return value.toString(16).padStart(16, '0');
  })();
  assert.equal(receipt.mode, 'resident-in-place');
  assert.equal(receipt.sourceDirectory, fs.realpathSync(fixture));
  assert.equal(receipt.verified, true);
  assert.equal(receipt.originalFilesUntouched, true);
  assert.deepEqual(Object.keys(receipt).filter(field => /destination|portable|launcher/i.test(field)), [], 'no copy or portable-launcher fields');
  assert.deepEqual([...new Set(stages)], ['validating', 'staging', 'installing', 'verifying', 'complete']);
  assert.equal(receipt.sourceExecutableSha256, resident.SOURCE_EXE_SHA256);
  assert.equal(receipt.sourceDllSha256, resident.SOURCE_DLL_SHA256);
  assert.equal(fileHash(receipt.executablePath), resident.SOURCE_EXE_SHA256);
  assert.equal(fileHash(receipt.dllPath), resident.SOURCE_DLL_SHA256);
  assert.equal(fileHash(receipt.adapterPath), resident.ADAPTER_SHA256);
  assert.equal(fs.readFileSync(receipt.publicKeyPath, 'utf8'), key.pem);
  assert.equal(fs.readFileSync(receipt.licensePath, 'utf8'), license.text);
  // Some distributions include a legacy root license; others carry only the
  // original executable/DLL. In-place support must preserve whichever is true.
  const legacyLicense = path.join(fixture, 'license.json');
  if ('license.json' in pristine) assert.equal(fileHash(legacyLicense), pristine['license.json'], 'legacy root license is not replaced');
  else assert.equal(fs.existsSync(legacyLicense), false, 'in-place support does not create a legacy root license');
  const after = treeSnapshot(fixture);
  for (const [name, digest] of Object.entries(pristine)) assert.equal(after[name], digest, `original/member file unchanged: ${name}`);
  for (const extra of Object.keys(after)) if (!(extra in pristine)) assert.ok(/^(version\.dll|\.certa\\)/.test(extra), `only additive adapter/state: ${extra}`);

  // Updating must keep the original private files intact but replace only the
  // installation's own license. Changing the staged manifest proves that a
  // post-promotion verification failure restores the prior installation.
  const licenseTwo = signLicense({
    licenseId: 'CERTA-RESIDENT-UPDATED', type: 'TEAM', issued: '2026-12-29', expires: '2098-12-31', machineIds: [hardware.machineId],
  }, pair.privateKeyPem);
  const backupKey = fs.readFileSync(receipt.publicKeyPath), backupLicense = fs.readFileSync(receipt.licensePath);
  const manifestPath = path.join(receipt.stateDirectory, 'install.json');
  const backupManifest = fs.readFileSync(manifestPath);
  await assert.rejects(resident.installInPlace({ sourceDirectory: fixture, publicKeyPem: key.pem, licenseText: licenseTwo.text }, {
    now: new Date('2026-12-29T06:05:00Z'), machineId: hardware.machineId,
    beforeCommitFiles: async ({ stage }) => { await fsp.writeFile(path.join(stage, 'install.json'), '{"tampered":true}', 'utf8'); },
  }), error => error instanceof DeployError && error.code === 'SELF_CHECK_FAILED');
  assert.equal(fs.readFileSync(receipt.publicKeyPath).equals(backupKey), true);
  assert.equal(fs.readFileSync(receipt.licensePath).equals(backupLicense), true);
  assert.equal(fs.readFileSync(manifestPath).equals(backupManifest), true);
  assert.equal(fs.readdirSync(fixture).filter(name => name.startsWith('.certa-resident-')).length, 0, 'failed update leaves no staging/backup residue');
  const updated = await resident.installInPlace({ sourceDirectory: fixture, publicKeyPem: key.pem, licenseText: licenseTwo.text }, {
    now: new Date('2026-12-29T06:10:00Z'), machineId: hardware.machineId,
  });
  assert.equal(updated.updatedExisting, true);
  assert.equal(updated.filesAdded, 3);
  assert.notEqual(updated.installId, receipt.installId);
  assert.equal(updated.licenseId, 'CERTA-RESIDENT-UPDATED');
  assert.equal(fileHash(receipt.adapterPath), resident.ADAPTER_SHA256);
  for (const [name, digest] of Object.entries(pristine)) assert.equal(fileHash(path.join(fixture, name)), digest, `still original after update: ${name}`);

  // Start the actual Svfic.exe directly. No launcher, Frida, Certa IPC or
  // Electron is in its parent/process chain. The environment below is an
  // additional guard so the test never resolves profiles into the user's dirs.
  const sandboxEnv = {
    ...process.env, APPDATA: outsideRoaming, LOCALAPPDATA: outsideLocal,
    USERPROFILE: path.join(probeRoot, 'unused-home'), PROGRAMDATA: path.join(probeRoot, 'unused-programdata'),
    TEMP: path.join(probeRoot, 'unused-temp'), TMP: path.join(probeRoot, 'unused-temp'),
  };
  fs.mkdirSync(sandboxEnv.TEMP, { recursive: true });
  // WinForms resolves its activation-context files from TEMP at startup.
  // A real desktop already has this folder; fresh isolated tests must create it.
  handle = await resident.launchInstalled(updated, { now: new Date('2026-12-29T06:20:00Z'), env: sandboxEnv });
  let status, view, last, probeError;
  const deadline = Date.now() + 24000;
  while (Date.now() < deadline) {
    try {
      if (fs.existsSync(receipt.statusPath)) status = JSON.parse(fs.readFileSync(receipt.statusPath, 'utf8'));
      last = inspectProcess(handle.pid);
      if (status?.ok && last.responding && /svfic/i.test(last.title || '')) { view = last; break; }
    } catch (error) { probeError = error.message; last = { error: error.message }; }
    await pause(250);
  }
  if (!view) t.diagnostic(`statusPath=${receipt.statusPath}; exists=${fs.existsSync(receipt.statusPath)}; probeError=${probeError}; children=${JSON.stringify(fs.readdirSync(path.join(receipt.stateDirectory, 'Roaming', 'svfic')))}`);
  assert.ok(view, `真实原地启动应保持响应并加载适配器：${JSON.stringify({ last, status })}`);
  assert.equal(view.id, handle.pid);
  assert.equal(view.name.toLowerCase(), 'svfic');
  assert.equal(view.responding, true);
  assert.match(view.title, /svfic/i);
  assert.equal(fs.realpathSync(view.path).toLowerCase(), fs.realpathSync(path.join(fixture, 'Svfic.exe')).toLowerCase());
  assert.equal(handle.pid, updated && view.id);
  assert.equal(handle.child.spawnfile?.toLowerCase(), path.join(fs.realpathSync(fixture), 'Svfic.exe').toLowerCase());
  assert.equal(status.pid, handle.pid, 'status belongs to this actual Svfic process');
  assert.equal(status.ok, true);
  assert.equal(status.keyBytes, 451);
  assert.ok(status.changedBytes > 0 && status.changedBytes <= 451, `in-memory key slot changed ${status.changedBytes}/451 bytes`);
  assert.equal(status.keyRva, 0x1b9620);
  // If native module enumeration lists our app-local adapter, it must resolve
  // to the original directory, never system32 or a copy.
  const versionModule = (view.modules || []).find(name => /version\.dll$/i.test(name));
  if (versionModule) assert.equal(fs.realpathSync(versionModule).toLowerCase(), fs.realpathSync(receipt.adapterPath).toLowerCase());
  assert.equal(fs.readFileSync(receipt.licensePath, 'utf8'), licenseTwo.text, 'private profile belongs to this installation and persists');
  assert.equal(fs.existsSync(outsideRoaming), false, 'launch does not fall through to the test environment profile');
  assert.equal(fs.existsSync(outsideLocal), false);
  t.diagnostic(`Svfic PID=${handle.pid} title=${view.title} adapted=${status.changedBytes}/451 bytes status=${status.code}`);
  if (process.env.CERTA_RESIDENT_SCREENSHOT) {
    // Optional visual-review evidence is captured by the separately supplied
    // desktop capture utility; no screenshot dependency is needed for tests.
    fs.writeFileSync(path.join(path.dirname(process.env.CERTA_RESIDENT_SCREENSHOT), 'resident-live.json'), JSON.stringify({ view, status }, null, 2));
  }
  const ended = await handle.stop({ timeoutMs: 9000 });
  assert.equal(ended.pid, view.id);
  handle = null;
  assert.equal(fs.existsSync(path.join(fixture, 'Svfic.exe')), true);
  assert.equal(fileHash(path.join(fixture, 'version.dll')), resident.ADAPTER_SHA256);
  for (const [name, digest] of Object.entries(pristine)) assert.equal(fileHash(path.join(fixture, name)), digest, `original stays intact after run/exit: ${name}`);
  assert.deepEqual(treeSnapshot(ORIGINAL), beforeOriginal, 'real source directory was never touched by this fixture test');
  if (realProfile) assert.deepEqual(treeSnapshot(originalRoaming), realProfile, 'real user roaming license/trial/usage files stay unchanged');
  assert.deepEqual(registrySnapshot(), registryBefore, 'real HKCU\\Software\\svfic stays unchanged');
  // t.after removes only this fixture's adapter registry overlay.
});
