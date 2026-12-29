'use strict';

/**
 * Resident installation for Svfic v1.52.
 *
 * The original EXE and svfrt.dll are opened read-only and are never patched
 * on disk.  An app-local version.dll and a private .certa directory are added
 * beside them.  When that EXE starts, the adapter redirects only its own
 * profile reads/writes and swaps the verification key in its loaded copy of
 * svfrt.dll.  A later launch from Explorer uses exactly the same files.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { verifyLicense, normalizeInput } = require('./core/license');
const { DeployError, validatePublicKey } = require('./deploy');

const ADAPTER_FILENAME = 'version.dll';
const ADAPTER_ASSET = path.join(__dirname, '..', 'assets', 'native', 'svfic_resident_adapter.dll');
const ADAPTER_SHA256 = 'ef5d68aa1552966cad53750673fe8bd878c739c1ce21173858fa17114fa373dc';
const ADAPTER_API = 2;
const STATE_DIRECTORY = '.certa';
const MANIFEST = 'install.json';
const SCHEMA = 'certa-resident-install/v1';
const SOURCE_EXE_SHA256 = '9846daa69521a5a4377419387158390817e01ed3c451a5beb1765103a3b85c5c';
const SOURCE_DLL_SHA256 = 'fcb7ddbb62a292bf8c42ce68d4d4e470ac7e1c2769510d142825046b93237380';
const STAGES = Object.freeze(['validating', 'staging', 'installing', 'verifying', 'complete']);
const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');
const exists = file => { try { fs.lstatSync(file); return true; } catch (error) { if (error.code === 'ENOENT') return false; throw error; } };
const isInside = (parent, child) => {
  const rel = path.relative(parent.toLowerCase(), child.toLowerCase());
  return Boolean(rel) && !path.isAbsolute(rel) && rel.split(path.sep)[0] !== '..';
};

function readAdapterAsset() {
  let data;
  try { data = fs.readFileSync(ADAPTER_ASSET); }
  catch (error) { throw new DeployError('ADAPTER_ASSET_MISSING', 'svfic 安装包缺少原目录适配器，无法部署。', undefined, error); }
  if (data.length === 0 || sha256(data) !== ADAPTER_SHA256) {
    throw new DeployError('ADAPTER_ASSET_INVALID', '原目录适配器摘要不匹配，已停止部署。');
  }
  return data;
}

function validManifest(value) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    value.schema === SCHEMA && value.adapterApi === ADAPTER_API &&
    value.adapterSha256 === ADAPTER_SHA256 &&
    value.sourceExecutableSha256 === SOURCE_EXE_SHA256 &&
    value.sourceDllSha256 === SOURCE_DLL_SHA256 &&
    value.executableSha256 === SOURCE_EXE_SHA256 && value.dllSha256 === SOURCE_DLL_SHA256 &&
    typeof value.licenseId === 'string' && typeof value.publicKeyFingerprint === 'string' &&
    typeof value.installedAt === 'string';
}

async function readManifest(stateDirectory) {
  const manifestPath = path.join(stateDirectory, MANIFEST);
  if (!exists(manifestPath)) return null;
  try {
    const stat = await fsp.lstat(manifestPath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 65536) throw new Error('unsafe manifest');
    const value = JSON.parse(await fsp.readFile(manifestPath, 'utf8'));
    if (!validManifest(value)) throw new Error('unsupported manifest');
    return value;
  } catch (error) {
    throw new DeployError('INSTALL_STATE_CONFLICT', '目录中的 .certa 不是完整、受支持的原目录部署，请先备份并通过 svfic 修复。', undefined, error);
  }
}

/**
 * Read-only inspection. No source directory, adapter file, or private profile
 * is created here. Existing original files are checked against known hashes.
 */
async function inspectSource(sourceDirectory) {
  if (typeof sourceDirectory !== 'string' || !sourceDirectory.trim() || sourceDirectory.includes('\0')) {
    throw new DeployError('INVALID_INPUT', '请提供有效的 Svfic 程序目录。');
  }
  if (!path.isAbsolute(sourceDirectory)) throw new DeployError('SOURCE_NOT_ABSOLUTE', 'Svfic 程序目录必须是绝对路径。');
  let directory;
  try { directory = await fsp.realpath(path.resolve(sourceDirectory)); }
  catch (error) { throw new DeployError('SOURCE_MISSING', '找不到 Svfic 程序目录。', undefined, error); }
  if (!(await fsp.stat(directory)).isDirectory()) throw new DeployError('SOURCE_NOT_DIRECTORY', '请选择 Svfic 所在的文件夹。');
  const executablePath = path.join(directory, 'Svfic.exe');
  const dllPath = path.join(directory, 'svfrt.dll');
  let exe, dll;
  try {
    const [exeStat, dllStat] = await Promise.all([fsp.lstat(executablePath), fsp.lstat(dllPath)]);
    if (!exeStat.isFile() || exeStat.isSymbolicLink() || !dllStat.isFile() || dllStat.isSymbolicLink()) throw new Error('not regular');
    [exe, dll] = await Promise.all([fsp.readFile(executablePath), fsp.readFile(dllPath)]);
  } catch (error) { throw new DeployError('SOURCE_FILE_MISSING', '所选目录缺少 Svfic.exe 或 svfrt.dll，或文件无法读取。', undefined, error); }
  const executableSha256 = sha256(exe), dllSha256 = sha256(dll);
  if (executableSha256 !== SOURCE_EXE_SHA256) throw new DeployError('UNSUPPORTED_SOURCE_EXE', '所选 Svfic.exe 不是未修改的 Svfic v1.52 主程序，请选择原始程序目录。');
  if (dllSha256 !== SOURCE_DLL_SHA256) throw new DeployError('UNSUPPORTED_SOURCE_DLL', '所选 svfrt.dll 不是受支持的原始 1.52 验证模块，请选择未修改的程序目录。');

  const stateDirectory = path.join(directory, STATE_DIRECTORY);
  const adapterPath = path.join(directory, ADAPTER_FILENAME);
  const adapterExists = exists(adapterPath);
  let adapterCompatible = false, adapterSha256 = null;
  if (adapterExists) {
    const stat = await fsp.lstat(adapterPath);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new DeployError('ADAPTER_CONFLICT', '原目录的 version.dll 不是普通文件，未改写任何内容。请先检查该文件。');
    adapterSha256 = sha256(await fsp.readFile(adapterPath));
    if (adapterSha256 !== ADAPTER_SHA256) {
      throw new DeployError('ADAPTER_CONFLICT', '原目录已有其他 version.dll。为保留该文件，svfic 不会覆盖它；请先备份并移走该文件。');
    }
    adapterCompatible = true;
  }
  let previous = null;
  if (exists(stateDirectory)) {
    const stat = await fsp.lstat(stateDirectory);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new DeployError('INSTALL_STATE_CONFLICT', '.certa 路径不是普通目录，未改写任何内容。请检查后重试。');
    previous = await readManifest(stateDirectory);
    if (!previous) throw new DeployError('INSTALL_STATE_CONFLICT', '原目录中已有不是由 svfic 部署创建的 .certa，未改写任何内容。请先备份该目录。');
  }
  return {
    sourceDirectory: directory, executablePath, dllPath,
    executableSha256, dllSha256, adapterPath, adapterSha256, adapterCompatible,
    stateDirectory, publicKeyPath: path.join(stateDirectory, 'public.key'),
    licensePath: path.join(stateDirectory, 'Roaming', 'svfic', 'license.json'),
    statusPath: path.join(stateDirectory, 'status.json'),
    installed: Boolean(previous && adapterCompatible), previous,
  };
}

function validateLicense(licenseText, key, options) {
  if (typeof licenseText !== 'string' || !licenseText.trim() || licenseText.includes('\0') || Buffer.byteLength(licenseText, 'utf8') > 65536) {
    throw new DeployError('LICENSE_INVALID', '许可证无效，请重新签发后再部署。');
  }
  let result;
  try { result = verifyLicense(licenseText, { publicKeyPem: key.pem, now: options.now || new Date(), ...(options.machineId ? { machineId: options.machineId } : {}) }); }
  catch (error) { throw new DeployError('LICENSE_INVALID', '许可证校验失败，请重新签发后再部署。', undefined, error); }
  if (!result.valid) {
    const code = result.code === 2 ? 'LICENSE_EXPIRED' : result.code === 3 ? 'LICENSE_MACHINE_MISMATCH' : result.code === 4 ? 'LICENSE_SIGNATURE_INVALID' : 'LICENSE_INVALID';
    const message = result.code === 2 ? '这张许可证已过期，请重新签发后再部署。' : result.code === 3 ? '这张许可证绑定的不是本机，请换用本机许可证。' : result.code === 4 ? '许可证签名与当前签发密钥不匹配，请重新签发。' : '许可证内容或日期无效，请重新签发后再部署。';
    throw new DeployError(code, message, { reason: result.reason });
  }
  let normalized;
  try {
    const document = result.document;
    normalized = normalizeInput({ licenseId: document.license_id, type: document.type, issued: document.issued, expires: document.expires,
      machineIds: document.dual === true ? [document.machine_id, document.machine_id_2] : [document.machine_id] });
  } catch (error) { throw new DeployError('LICENSE_INVALID', '许可证缺少有效的编号、版本或日期，请重新签发。', undefined, error); }
  return { licenseId: normalized.licenseId, issued: normalized.issued, expires: normalized.expires, type: normalized.type, machineIds: normalized.machineIds, dual: normalized.machineIds.length === 2 };
}

function processesUsing(directory) {
  if (process.platform !== 'win32') return [];
  const script = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $dir=[IO.Path]::GetFullPath($env:CERTA_RESIDENT_DIR).TrimEnd('\\'); Get-CimInstance Win32_Process -Filter \"Name='Svfic.exe'\" | ForEach-Object { try { if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($_.ExecutablePath)) -ieq $dir) { [Console]::Out.Write($_.ProcessId.ToString() + \"`n\") } } catch {} }";
  const probe = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, encoding: 'utf8', timeout: 10000, env: { ...process.env, CERTA_RESIDENT_DIR: directory } });
  if (probe.status !== 0) throw new DeployError('PROCESS_CHECK_FAILED', '无法确认原目录中的 Svfic 是否已关闭，请稍后重试。');
  return probe.stdout.split(/\r?\n/).map(item => Number(item.trim())).filter(value => Number.isSafeInteger(value) && value > 0);
}

async function verifyCommitted(info, receipt, key, licenseBytes) {
  const [exe, dll, adapter, publicKey, license, manifestText] = await Promise.all([
    fsp.readFile(info.executablePath), fsp.readFile(info.dllPath), fsp.readFile(info.adapterPath),
    fsp.readFile(info.publicKeyPath, 'utf8'), fsp.readFile(info.licensePath), fsp.readFile(path.join(info.stateDirectory, MANIFEST), 'utf8'),
  ]);
  let manifest;
  try { manifest = JSON.parse(manifestText); } catch { manifest = null; }
  if (sha256(exe) !== SOURCE_EXE_SHA256 || sha256(dll) !== SOURCE_DLL_SHA256 ||
      sha256(adapter) !== ADAPTER_SHA256 || publicKey !== key.pem ||
      !license.equals(licenseBytes) || !validManifest(manifest) || manifest.installId !== receipt.installId ||
      manifest.licenseId !== receipt.licenseId || manifest.publicKeyFingerprint !== key.fingerprint) {
    throw new DeployError('SELF_CHECK_FAILED', '安装后回读自检失败，已恢复部署前状态。');
  }
}

/**
 * Install or update the resident adapter in the selected Svfic directory.
 * All new private files are staged first. Existing EXE, DLL, root license
 * files, prior unrelated files and real user profiles are never written.
 */
async function installInPlace(input, options = {}) {
  const emit = event => { try { options.onProgress?.({ ...event }); } catch { /* UI notifications cannot abort an install */ } };
  emit({ stage: 'validating', message: '正在核对原始程序与授权…', completedFiles: 0, totalFiles: 3, completedBytes: 0, totalBytes: 0 });
  const info = await inspectSource(input?.sourceDirectory);
  const key = validatePublicKey(input?.publicKeyPem);
  const now = options.now instanceof Date ? options.now : new Date(options.now ?? Date.now());
  const license = validateLicense(input?.licenseText, key, { now, machineId: options.machineId });
  const licenseBytes = Buffer.from(input.licenseText, 'utf8');
  const adapterBytes = readAdapterAsset();
  const running = processesUsing(info.sourceDirectory);
  if (running.length) throw new DeployError('SVFIC_RUNNING', `原目录的 Svfic 正在运行（PID ${running.join('、')}）。请先关闭它，再点击部署。`);
  await options.beforeCommit?.({ sourceDirectory: info.sourceDirectory, stateDirectory: info.stateDirectory, publicKeyFingerprint: key.fingerprint, licenseId: license.licenseId });

  const token = crypto.randomUUID();
  const stage = path.join(info.sourceDirectory, `.certa-resident-stage-${token}`);
  const backup = path.join(info.sourceDirectory, `.certa-resident-backup-${token}`);
  const temporaryAdapter = path.join(info.sourceDirectory, `.certa-resident-${token}.tmp`);
  const installedAt = now.toISOString();
  const installId = crypto.randomUUID();
  const receipt = {
    schema: SCHEMA, schemaVersion: 1, mode: 'resident-in-place', installId, installedAt,
    sourceDirectory: info.sourceDirectory, executablePath: info.executablePath, dllPath: info.dllPath,
    stateDirectory: info.stateDirectory, adapterPath: info.adapterPath, publicKeyPath: info.publicKeyPath, licensePath: info.licensePath, statusPath: info.statusPath,
    executableSha256: SOURCE_EXE_SHA256, dllSha256: SOURCE_DLL_SHA256,
    sourceExecutableSha256: SOURCE_EXE_SHA256, sourceDllSha256: SOURCE_DLL_SHA256, adapterSha256: ADAPTER_SHA256, adapterApi: ADAPTER_API,
    publicKeyFingerprint: key.fingerprint, licenseId: license.licenseId, licenseIssued: license.issued,
    licenseExpires: license.expires, licenseType: license.type, dual: license.dual, licenseBytes: licenseBytes.length,
    filesAdded: info.adapterCompatible ? 3 : 4, originalFilesUntouched: true, verified: true, updatedExisting: Boolean(info.previous),
  };
  let staged = false, backedUp = false, promoted = false, adapterCommitted = false;
  try {
    await fsp.mkdir(path.join(stage, 'Roaming', 'svfic'), { recursive: true });
    staged = true;
    emit({ stage: 'staging', message: '正在准备进程内适配器与专属授权…', completedFiles: 0, totalFiles: 3, completedBytes: 0, totalBytes: licenseBytes.length + adapterBytes.length });
    await fsp.writeFile(path.join(stage, 'public.key'), key.pem, { encoding: 'ascii', flag: 'wx' });
    await fsp.writeFile(path.join(stage, 'Roaming', 'svfic', 'license.json'), licenseBytes, { flag: 'wx' });
    await fsp.writeFile(path.join(stage, MANIFEST), JSON.stringify(receipt, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
    if (!info.adapterCompatible) await fsp.writeFile(temporaryAdapter, adapterBytes, { flag: 'wx' });
    emit({ stage: 'installing', message: info.adapterCompatible ? '正在更新专属授权并保留原程序…' : '正在接入原目录；新增 version.dll 与 .certa，不改写原件…', completedFiles: 2, totalFiles: 3, completedBytes: licenseBytes.length, totalBytes: licenseBytes.length + adapterBytes.length });
    if (typeof options.beforeCommitFiles === 'function') await options.beforeCommitFiles({ stage, backup, temporaryAdapter });
    const interrupted = processesUsing(info.sourceDirectory);
    if (interrupted.length) throw new DeployError('SVFIC_RUNNING', '部署期间 Svfic 已启动，未替换任何授权。请关闭后重试。');
    if (info.previous) { await fsp.rename(info.stateDirectory, backup); backedUp = true; }
    await fsp.rename(stage, info.stateDirectory); promoted = true;
    if (!info.adapterCompatible) { await fsp.rename(temporaryAdapter, info.adapterPath); adapterCommitted = true; }
    emit({ stage: 'verifying', message: '正在回读适配器、公钥与授权，核对原件摘要…', completedFiles: 3, totalFiles: 3, completedBytes: licenseBytes.length + adapterBytes.length, totalBytes: licenseBytes.length + adapterBytes.length });
    await verifyCommitted(info, receipt, key, licenseBytes);
  } catch (error) {
    let rollbackError = null;
    const attempt = async task => { try { await task(); } catch (failure) { rollbackError ||= failure; } };
    if (adapterCommitted) await attempt(() => fsp.unlink(info.adapterPath));
    if (promoted) await attempt(() => fsp.rm(info.stateDirectory, { recursive: true, force: true, maxRetries: 4, retryDelay: 80 }));
    if (backedUp) await attempt(() => fsp.rename(backup, info.stateDirectory));
    if (staged && exists(stage)) await attempt(() => fsp.rm(stage, { recursive: true, force: true }));
    if (exists(temporaryAdapter)) await attempt(() => fsp.unlink(temporaryAdapter));
    if (rollbackError) throw new DeployError('ROLLBACK_FAILED', '部署失败，且未能完整恢复原目录；请保留现场并检查 .certa 与 version.dll。', { causeCode: error.code }, error);
    if (error instanceof DeployError) throw error;
    throw new DeployError(error.code === 'EPERM' || error.code === 'EBUSY' || error.code === 'EACCES' ? 'INSTALL_ACCESS_DENIED' : 'INSTALL_FAILED', error.code === 'EPERM' || error.code === 'EBUSY' || error.code === 'EACCES' ? '没有写入该目录的权限，或文件正被占用。请确认 Svfic 已关闭后重试。' : '原目录部署未能完成，已恢复部署前状态。', undefined, error);
  }
  if (backedUp) { try { await fsp.rm(backup, { recursive: true, force: true, maxRetries: 4, retryDelay: 80 }); } catch { /* the new installation is already verified */ } }
  emit({ stage: 'complete', message: '原目录部署完成。以后直接启动 Svfic.exe，无需打开 svfic。', completedFiles: 3, totalFiles: 3, completedBytes: licenseBytes.length + adapterBytes.length, totalBytes: licenseBytes.length + adapterBytes.length });
  return receipt;
}

/** Validate the installed files again before spawning the direct EXE. */
async function launchInstalled(receipt, options = {}) {
  if (!receipt || receipt.mode !== 'resident-in-place' || typeof receipt.sourceDirectory !== 'string') throw new DeployError('INSTALL_REQUIRED', '请先把授权部署到 Svfic 原目录。');
  const info = await inspectSource(receipt.sourceDirectory);
  if (!info.installed || !info.previous) throw new DeployError('INSTALL_REQUIRED', '原目录部署不完整，请重新部署后再启动。');
  if (info.previous.licenseId !== receipt.licenseId || info.previous.publicKeyFingerprint !== receipt.publicKeyFingerprint) throw new DeployError('INSTALL_CHANGED', '原目录授权已更新，请重新查看部署结果后再启动。');
  const keyPem = await fsp.readFile(info.publicKeyPath, 'utf8');
  const key = validatePublicKey(keyPem);
  const licenseText = await fsp.readFile(info.licensePath, 'utf8');
  validateLicense(licenseText, key, { now: options.now || new Date() });
  const running = processesUsing(info.sourceDirectory);
  if (running.length) throw new DeployError('SVFIC_RUNNING', `原目录的 Svfic 已在运行（PID ${running.join('、')}）。请直接切换到该窗口，或关闭后重新启动。`);
  let child;
  try {
    child = spawn(info.executablePath, [], { cwd: info.sourceDirectory, env: options.env || process.env, stdio: 'ignore', windowsHide: false });
    await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
  } catch (error) { throw new DeployError('LAUNCH_FAILED', '无法启动原目录的 Svfic.exe，请检查文件完整性和权限。', undefined, error); }
  let settled = false, resolveCompletion;
  const completion = new Promise(resolve => { resolveCompletion = resolve; });
  const settle = result => { if (settled) return; settled = true; resolveCompletion({ ...result, pid: child.pid, exitedAt: new Date().toISOString() }); };
  child.once('exit', (code, signal) => settle({ code, signal }));
  child.once('error', error => settle({ spawnError: error.message, code: null, signal: null }));
  const handle = {
    pid: child.pid, executablePath: info.executablePath, directory: info.sourceDirectory,
    stateDirectory: info.stateDirectory, licenseId: info.previous.licenseId, installedAt: info.previous.installedAt,
    startedAt: new Date().toISOString(), child, completion,
    async stop({ timeoutMs = 8000 } = {}) {
      if (settled) return completion;
      if (options.stopProcess) { await options.stopProcess(child.pid, info.executablePath); }
      else {
        if (process.platform !== 'win32') child.kill();
        else {
          const alive = () => { try { process.kill(child.pid, 0); return true; } catch { return false; } };
          if (alive()) spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, timeout: 5000, encoding: 'utf8' });
        }
      }
      const timed = await Promise.race([completion, new Promise(resolve => setTimeout(() => resolve(null), timeoutMs))]);
      if (!timed) throw new DeployError('LAUNCH_STOP_FAILED', '无法关闭本次启动的 Svfic 进程，请稍后重试。');
      return timed;
    },
  };
  return handle;
}

module.exports = {
  ADAPTER_FILENAME, ADAPTER_ASSET, ADAPTER_SHA256, ADAPTER_API,
  STATE_DIRECTORY, MANIFEST, SCHEMA, SOURCE_EXE_SHA256, SOURCE_DLL_SHA256, STAGES,
  inspectSource, installInPlace, launchInstalled, validateLicense,
};
