'use strict';

const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');
const crypto = require('node:crypto');
const {
  app, BrowserWindow, dialog, ipcMain, Menu, safeStorage, clipboard, shell,
} = require('electron');
const {
  LicenseError, signLicense, verifyLicense,
} = require('./core/license');
const {
  publicKeyDetails, samePublicKey, createKeyPairAsync, inspectPrivateKey,
} = require('./core/keys');
const { targetPublicKeyPem, targetFingerprint } = require('./core/official-key');
const { readLocalHardware, MachineFingerprintError } = require('./core/machine');
const { Store } = require('./core/store');
const {
  HELPER_FILENAME, runtimePublicKey, validateRuntimeLicense, resolveDefaultTarget,
} = require('./core/runtime');
const { RuntimeLauncher } = require('./runtime');
const { DeployError } = require('./deploy');
const { installDeploymentIpc } = require('./deployment-ipc');

app.setName('svfic');
const userDataOverride = process.env.CERTA_USER_DATA;
if (userDataOverride) {
  app.setPath('userData', path.resolve(userDataOverride));
} else {
  // Keep existing keys, history and deployment records after the visible
  // rename. This also remains separate from the target app's svfic profile.
  app.setPath('userData', path.join(app.getPath('appData'), 'Certa'));
}

const OFFICIAL_ID = 'official-v1';
const MAX_HISTORY = 80;
let mainWindow = null;
let store = null;
let runtimeLauncher = null;
let deploymentBridge = null;
let runtimeTarget = '';
let runtimeTargetPicked = false;

function refreshDefaultTarget(force = false) {
  if (runtimeTargetPicked && !force) return;
  const candidate = resolveDefaultTarget({
    isPackaged: app.isPackaged,
    appPath: app.getAppPath(),
    resourcesPath: process.resourcesPath,
    exists: fs.existsSync,
  });
  if (candidate) runtimeTarget = candidate;
}

function runtimeInfo() {
  refreshDefaultTarget();
  if (runtimeTargetPicked && !fs.existsSync(runtimeTarget)) runtimeTargetPicked = false;
  return {
    ...runtimeLauncher.snapshot(),
    targetPath: runtimeTarget,
    targetExists: Boolean(runtimeTarget) && fs.existsSync(runtimeTarget),
  };
}

function helperPath() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'native', HELPER_FILENAME)
    : path.join(__dirname, '..', 'assets', 'native', HELPER_FILENAME);
}

function ok(data) {
  return { ok: true, data };
}

function fail(error) {
  if (error instanceof DeployError) {
    const errorView = { message: error.message, code: error.code };
    if (error.code === 'DESTINATION_EXISTS' && typeof error.details?.destinationDirectory === 'string') {
      errorView.field = error.details.destinationDirectory;
    }
    return { ok: false, error: errorView };
  }
  if (error instanceof LicenseError) {
    return { ok: false, error: { message: error.message, code: error.code, field: error.field } };
  }
  if (error instanceof MachineFingerprintError) {
    return { ok: false, error: { message: error.message, code: error.code, field: error.field } };
  }
  return {
    ok: false,
    error: { message: error?.message && error.message.length < 280 ? error.message : '操作未能完成，请重试。', code: 'OPERATION_FAILED' },
  };
}

function guard(handler) {
  return async (event, ...args) => {
    try {
      return ok(await handler(event, ...args));
    } catch (error) {
      return fail(error);
    }
  };
}

function publicView(record) {
  const hasPrivate = Boolean(record.sealedPrivateKey || record.privateKeyPem);
  return {
    id: record.id,
    label: record.label,
    source: record.source,
    bits: record.bits,
    createdAt: record.createdAt,
    spkiFingerprint: record.spkiFingerprint,
    official: record.official === true,
    canSign: hasPrivate,
    protection: record.sealedPrivateKey ? 'os' : hasPrivate ? 'file' : 'none',
  };
}

function keyringView(keyring) {
  return {
    activeKeyId: keyring.activeKeyId,
    keys: keyring.keys.map(publicView),
  };
}

function sealPrivate(record, privateKeyPem) {
  if (safeStorage.isEncryptionAvailable()) {
    record.sealedPrivateKey = safeStorage.encryptString(privateKeyPem).toString('base64');
    delete record.privateKeyPem;
  } else {
    record.privateKeyPem = privateKeyPem;
    delete record.sealedPrivateKey;
  }
  return record;
}

function revealPrivate(record) {
  if (record.sealedPrivateKey) {
    try {
      return safeStorage.decryptString(Buffer.from(record.sealedPrivateKey, 'base64'));
    } catch {
      throw new LicenseError('无法通过当前系统账户解密私钥。', 'KEY_LOCKED');
    }
  }
  if (record.privateKeyPem) return record.privateKeyPem;
  throw new LicenseError('这把密钥只有公钥，不能签发。请导入匹配的私钥或创建新的密钥对。', 'KEY_UNPAIRED');
}

function newKeyRecord({ label, bits, publicKeyPem, privateKeyPem, source }) {
  const info = publicKeyDetails(publicKeyPem);
  const record = {
    id: `key-${crypto.randomUUID()}`,
    label: String(label || '').trim().slice(0, 40) || '本机开发密钥',
    source,
    bits: info.bits,
    createdAt: new Date().toISOString(),
    spkiFingerprint: info.fingerprint,
    official: false,
  };
  sealPrivate(record, privateKeyPem);
  return record;
}

async function ensureKeyring() {
  let keyring = store.loadKeyring();
  if (!keyring || !Array.isArray(keyring.keys)) {
    const pair = await createKeyPairAsync(2048);
    const officialInfo = publicKeyDetails(targetPublicKeyPem);
    if (officialInfo.fingerprint !== targetFingerprint) {
      throw new Error('内置验证公钥完整性校验失败。');
    }
    const official = {
      id: OFFICIAL_ID,
      label: '官方验证公钥',
      source: 'official',
      bits: officialInfo.bits,
      createdAt: new Date().toISOString(),
      spkiFingerprint: officialInfo.fingerprint,
      official: true,
      publicKeyPem: targetPublicKeyPem,
    };
    const developer = newKeyRecord({
      label: '本机开发密钥', bits: 2048,
      publicKeyPem: pair.publicKeyPem, privateKeyPem: pair.privateKeyPem, source: 'generated',
    });
    keyring = { version: 1, activeKeyId: developer.id, keys: [developer, official] };
    store.saveKeyring(keyring);
  }
  const previousOfficial = keyring.keys.find(key => key.id === OFFICIAL_ID);
  const official = {
    ...(previousOfficial || {}),
    id: OFFICIAL_ID,
    label: '官方验证公钥',
    source: 'official',
    bits: 2048,
    createdAt: previousOfficial?.createdAt || new Date().toISOString(),
    spkiFingerprint: targetFingerprint,
    official: true,
    publicKeyPem: targetPublicKeyPem,
  };
  keyring.keys = keyring.keys.filter(key => key.id !== OFFICIAL_ID).concat([official]);
  const active = keyring.keys.find(key => key.id === keyring.activeKeyId);
  if (!active || !publicView(active).canSign) {
    keyring.activeKeyId = keyring.keys.find(key => publicView(key).canSign)?.id || null;
  }
  return keyring;
}

function getRecord(keyring, id) {
  const record = keyring.keys.find(key => key.id === id);
  if (!record) throw new LicenseError('找不到所选密钥。', 'KEY_NOT_FOUND');
  return record;
}

function keySummary(record) {
  return {
    id: record.id,
    label: record.label,
    official: record.official === true,
    bits: record.bits,
    spkiFingerprint: record.spkiFingerprint,
    createdAt: record.createdAt,
  };
}

function safeFilename(label) {
  return String(label || 'svfic').replace(/[<>:"/\\|?*\x00-\x1f]/g, '-').replace(/[. ]+$/g, '').slice(0, 56) || 'svfic';
}

async function chooseSavePath(options) {
  const result = await dialog.showSaveDialog(mainWindow, options);
  return result.canceled || !result.filePath ? null : result.filePath;
}

function validatedLicenseExport(input) {
  if (typeof input?.text !== 'string' || input.text.length > 65536) {
    throw new LicenseError('许可证内容无效。', 'INVALID_INPUT');
  }
  let parsed;
  try { parsed = JSON.parse(input.text); } catch { throw new LicenseError('许可证内容不是有效 JSON。', 'INVALID_INPUT'); }
  if (!parsed || typeof parsed.license_id !== 'string' || typeof parsed.signature !== 'string') {
    throw new LicenseError('没有可导出的许可证。', 'INVALID_INPUT');
  }
  return input.text;
}

function svficLicenseDestination() {
  // A test can isolate Roaming AppData without touching the real Svfic profile.
  const appData = process.env.CERTA_SVFIC_APPDATA
    ? path.resolve(process.env.CERTA_SVFIC_APPDATA)
    : app.getPath('appData');
  return path.join(appData, 'svfic', 'license.json');
}

function registerIpc() {
  deploymentBridge = installDeploymentIpc({
    ipcMain, dialog, shell, store, app,
    ensureKeyring, revealPrivate, keyView: publicView,
    resolveKey: async keyRecord => ({ publicKeyPem: runtimePublicKey(revealPrivate(keyRecord)).pem, machineId: (await readLocalHardware()).machineId }),
    getWindow: () => mainWindow, getRuntimeTarget: () => runtimeTarget,
  });
  ipcMain.on('window:minimize', event => {
    BrowserWindow.fromWebContents(event.sender)?.minimize();
  });
  ipcMain.on('window:toggle-maximize', event => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return;
    if (window.isMaximized()) window.unmaximize();
    else window.maximize();
  });
  ipcMain.on('window:close', event => {
    BrowserWindow.fromWebContents(event.sender)?.close();
  });

  ipcMain.handle('app:info', guard(async () => ({
    name: app.getName(), version: app.getVersion(), electron: process.versions.electron,
    chrome: process.versions.chrome, node: process.versions.node,
    platform: process.platform, userData: app.getPath('userData'),
  })));

  // The page can open only the product's fixed public homepage. No URL or
  // protocol is accepted from the renderer; an explicit click is required.
  ipcMain.handle('app:open-homepage', guard(async () => {
    await shell.openExternal('https://www.svfic.com/');
    return { opened: true };
  }));

  ipcMain.handle('keys:list', guard(async () => keyringView(await ensureKeyring())));

  ipcMain.handle('keys:generate', guard(async (_event, input = {}) => {
    const requestedBits = Number(input.bits ?? 2048);
    if (![2048, 3072, 4096].includes(requestedBits)) {
      throw new LicenseError('密钥长度仅支持 2048、3072 或 4096 位。', 'INVALID_KEY_BITS', 'bits');
    }
    const label = typeof input.label === 'string' ? input.label.trim() : '';
    if (label.length > 40) {
      throw new LicenseError('密钥名称不能超过 40 个字符。', 'INVALID_LABEL', 'label');
    }
    const existing = await ensureKeyring();
    const pair = await createKeyPairAsync(requestedBits);
    const record = newKeyRecord({
      label: label || (existing.keys.length === 1 ? '本机开发密钥' : `开发密钥 ${existing.keys.length}`),
      bits: requestedBits,
      publicKeyPem: pair.publicKeyPem,
      privateKeyPem: pair.privateKeyPem,
      source: 'generated',
    });
    existing.keys.unshift(record);
    existing.activeKeyId = record.id;
    store.saveKeyring(existing);
    return { ...keyringView(existing), createdKeyId: record.id };
  }));

  ipcMain.handle('keys:import-private', guard(async (_event, input = {}) => {
    if (typeof input.pem !== 'string' || !input.pem.trim()) {
      throw new LicenseError('请粘贴或选择一张 PEM 私钥。', 'INVALID_PEM', 'pem');
    }
    if (input.pem.length > 32768) {
      throw new LicenseError('私钥内容超出 32 KB 限制。', 'INVALID_PEM', 'pem');
    }
    if (!input.pem.includes('PRIVATE KEY-----')) {
      throw new LicenseError('这是公钥或非 PEM 文本。导入签发密钥需要 RSA 私钥（BEGIN PRIVATE KEY 或 BEGIN RSA PRIVATE KEY）。', 'INVALID_PEM', 'pem');
    }
    let details;
    try {
      details = inspectPrivateKey(input.pem);
    } catch (error) {
      throw new LicenseError(error?.message?.includes('至少') || error?.message?.includes('超出') || error?.message?.includes('仅支持') ? error.message : '无法解析这张私钥，请确认 PEM 文本完整且未加密。', 'INVALID_PEM', 'pem');
    }
    const keyring = await ensureKeyring();
    const existing = keyring.keys.find(record => record.spkiFingerprint === details.publicInfo.fingerprint);
    if (existing) {
      sealPrivate(existing, details.privateKeyPem);
      existing.source = existing.official ? 'official' : 'imported';
      existing.bits = details.bits;
      keyring.activeKeyId = existing.id;
      store.saveKeyring(keyring);
      return keyringView(keyring);
    }
    const label = typeof input.label === 'string' && input.label.trim()
      ? input.label.trim().slice(0, 40) : '导入的签发密钥';
    const record = newKeyRecord({
      label, bits: details.bits, publicKeyPem: details.publicKeyPem,
      privateKeyPem: details.privateKeyPem,
      source: details.publicInfo.fingerprint === targetFingerprint ? 'official' : 'imported',
    });
    keyring.keys.unshift(record);
    keyring.activeKeyId = record.id;
    store.saveKeyring(keyring);
    return keyringView(keyring);
  }));

  ipcMain.handle('keys:set-active', guard(async (_event, id) => {
    const keyring = await ensureKeyring();
    const record = getRecord(keyring, id);
    if (!publicView(record).canSign) {
      throw new LicenseError('这把密钥没有配对的私钥，只能查看公钥指纹。', 'KEY_UNPAIRED');
    }
    keyring.activeKeyId = id;
    store.saveKeyring(keyring);
    return keyringView(keyring);
  }));

  ipcMain.handle('keys:export-public', guard(async (_event, id) => {
    const keyring = await ensureKeyring();
    const record = getRecord(keyring, id);
    const pem = record.publicKeyPem || (() => {
      const privatePem = revealPrivate(record);
      return crypto.createPublicKey(privatePem).export({ type: 'spki', format: 'pem' });
    })();
    const selected = await chooseSavePath({
      title: '导出 RSA 公钥', defaultPath: `svfic-${safeFilename(record.source === 'official' ? 'official' : 'dev')}-public.pem`,
      filters: [{ name: 'PEM 公钥', extensions: ['pem'] }],
    });
    if (!selected) return { canceled: true };
    fs.writeFileSync(selected, pem, { encoding: 'utf8' });
    return { canceled: false, filePath: selected };
  }));

  ipcMain.handle('keys:export-private', guard(async (_event, id) => {
    const keyring = await ensureKeyring();
    const record = getRecord(keyring, id);
    const privatePem = revealPrivate(record);
    const selected = await chooseSavePath({
      title: '导出 RSA 私钥', defaultPath: `svfic-${record.official ? 'official' : 'dev'}-private.pem`,
      filters: [{ name: 'PEM 私钥', extensions: ['pem'] }],
    });
    if (!selected) return { canceled: true };
    fs.writeFileSync(selected, privatePem, { encoding: 'utf8', mode: 0o600 });
    return { canceled: false, filePath: selected };
  }));

  ipcMain.handle('license:sign', guard(async (_event, input = {}) => {
    const keyring = await ensureKeyring();
    const record = getRecord(keyring, input.keyId || keyring.activeKeyId);
    if (!publicView(record).canSign) {
      throw new LicenseError('当前选中的是验证公钥，尚未配对私钥。请导入匹配的私钥或创建开发密钥对。', 'KEY_UNPAIRED');
    }
    const privatePem = revealPrivate(record);
    const signed = signLicense(input, privatePem);
    const createdAt = new Date().toISOString();
    const historyRecord = {
      id: `lic-${crypto.randomUUID()}`,
      createdAt,
      text: signed.text,
      licenseId: signed.normalized.licenseId,
      machineIds: signed.normalized.machineIds,
      issued: signed.normalized.issued,
      expires: signed.normalized.expires,
      type: signed.normalized.type,
      keyId: record.id,
      keyLabel: record.label,
      keyFingerprint: record.spkiFingerprint,
      keyOfficial: record.official === true,
    };
    const records = store.loadHistory();
    records.unshift(historyRecord);
    store.saveHistory(records.slice(0, MAX_HISTORY));
    return { ...signed, record: historyRecord, key: keySummary(record) };
  }));

  ipcMain.handle('license:verify', guard(async (_event, input = {}) => {
    const text = typeof input === 'string' ? input : String(input.text || '');
    if (text.length > 65536) throw new LicenseError('许可证文本超出 64 KB 限制。', 'INPUT_TOO_LARGE');
    let keyring = await ensureKeyring();
    let publicKeyPem;
    const record = keyring.keys.find(key => key.id === input.keyId);
    if (record) {
      publicKeyPem = record.publicKeyPem || crypto.createPublicKey(revealPrivate(record)).export({ type: 'spki', format: 'pem' });
    } else {
      publicKeyPem = targetPublicKeyPem;
    }
    const result = verifyLicense(text, {
      publicKeyPem,
      machineId: typeof input.machineId === 'string' ? input.machineId : undefined,
    });
    return { ...result, keyLabel: record ? record.label : '官方验证公钥' };
  }));

  ipcMain.handle('history:list', guard(async () => store.loadHistory()));
  ipcMain.handle('history:delete', guard(async (_event, id) => {
    if (typeof id !== 'string') throw new LicenseError('无效的记录编号。', 'INVALID_INPUT');
    const records = store.loadHistory().filter(record => record.id !== id);
    store.saveHistory(records);
    return records;
  }));

  ipcMain.handle('files:export-license', guard(async (_event, input = {}) => {
    const text = validatedLicenseExport(input);
    const selected = await chooseSavePath({
      title: '导出授权', defaultPath: 'license.json',
      filters: [{ name: 'Svfic 授权文件 (*.json)', extensions: ['json'] }],
      properties: ['createDirectory', 'showOverwriteConfirmation'],
    });
    if (!selected) return { canceled: true };
    fs.writeFileSync(selected, text, { encoding: 'utf8' });
    const svficPath = svficLicenseDestination();
    const normalized = value => process.platform === 'win32' ? path.resolve(value).toLowerCase() : path.resolve(value);
    return {
      canceled: false, filePath: selected, svficPath,
      alreadyInPlace: normalized(selected) === normalized(svficPath),
    };
  }));

  ipcMain.handle('files:place-license', guard(async (_event, input = {}) => {
    const text = validatedLicenseExport(input);
    const destination = svficLicenseDestination();
    try {
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.writeFileSync(destination, text, { encoding: 'utf8' });
    } catch (error) {
      const reason = ['EACCES', 'EPERM', 'EBUSY'].includes(error?.code)
        ? '没有写入权限，或文件正被其他程序占用。' : '请检查目标目录是否可写。';
      throw new LicenseError(`无法放入 Svfic 授权目录：${reason}`, 'LICENSE_PLACE_FAILED');
    }
    return { filePath: destination };
  }));

  ipcMain.handle('machine:local', guard(async () => readLocalHardware()));
  ipcMain.handle('clipboard:write', guard(async (_event, text) => {
    if (typeof text !== 'string' || text.length > 65536) {
      throw new LicenseError('剪贴板内容无效。', 'INVALID_INPUT');
    }
    clipboard.writeText(text);
    return true;
  }));

  ipcMain.handle('runtime:info', guard(async () => runtimeInfo()));

  ipcMain.handle('runtime:choose-target', guard(async () => {
    const snapshot = runtimeLauncher.snapshot();
    if (['starting', 'running', 'stopping'].includes(snapshot.phase)) {
      throw new LicenseError('请先关闭正在运行的 Svfic，再选择其他程序目录。', 'RUNTIME_BUSY');
    }
    refreshDefaultTarget();
    const result = await dialog.showOpenDialog(mainWindow, {
      title: '选择原始 Svfic v1.52 主程序',
      defaultPath: runtimeTarget ? path.dirname(runtimeTarget) : undefined,
      buttonLabel: '选择 Svfic.exe',
      properties: ['openFile'],
      filters: [{ name: '原始 Svfic v1.52', extensions: ['exe'] }],
    });
    if (result.canceled || !result.filePaths?.[0]) return { ...runtimeInfo(), canceled: true };
    runtimeTarget = path.resolve(result.filePaths[0]);
    runtimeTargetPicked = true;
    if (runtimeLauncher.snapshot().phase === 'failed') runtimeLauncher.resetStatus();
    return { ...runtimeInfo(), canceled: false };
  }));

  ipcMain.handle('runtime:launch', guard(async (_event, input = {}) => {
    if (!input || typeof input.recordId !== 'string' || !input.recordId) {
      throw new LicenseError('请先生成并签发一张许可证。', 'RUNTIME_LICENSE_MISSING');
    }
    const record = store.loadHistory().find(item => item.id === input.recordId);
    if (!record) throw new LicenseError('找不到这次签发的凭证，请重新签发后再启动。', 'RUNTIME_LICENSE_MISSING');
    const keyring = await ensureKeyring();
    if (record.keyId !== keyring.activeKeyId) {
      throw new LicenseError('当前签发密钥已变化。请使用所选密钥重新签发，再启动 Svfic。', 'RUNTIME_KEY_CHANGED');
    }
    const keyRecord = getRecord(keyring, record.keyId);
    if (!publicView(keyRecord).canSign) {
      throw new LicenseError('这张许可证没有可用的本机签发私钥。', 'KEY_UNPAIRED');
    }
    const key = runtimePublicKey(revealPrivate(keyRecord));
    validateRuntimeLicense(record, key.pem);
    refreshDefaultTarget();
    if (runtimeTargetPicked && !fs.existsSync(runtimeTarget)) runtimeTargetPicked = false;
    if (!runtimeTarget || !fs.existsSync(runtimeTarget)) {
      throw new LicenseError('未找到原始 Svfic v1.52。请先选择原始目录中的 Svfic.exe。', 'RUNTIME_TARGET_MISSING');
    }
    const launch = {
      licenseText: record.text,
      publicKeyPem: key.pem,
      targetPath: runtimeTarget,
      licenseId: record.licenseId,
      recordId: record.id,
      fingerprint: key.fingerprint,
    };
    // The launcher records this fingerprint atomically with its lease state.
    // Polling and the terminal receipt must refer to the key actually loaded
    // into Svfic, even if the active key changes later.
    return { ...runtimeInfo(), ...await runtimeLauncher.launch(launch) };
  }));

  ipcMain.handle('runtime:stop', guard(async () => {
    const result = await runtimeLauncher.stop();
    return { ...runtimeInfo(), ...result };
  }));
}

function createWindow() {
  const preload = path.join(__dirname, 'preload.js');
  mainWindow = new BrowserWindow({
    width: 1340, height: 880, minWidth: 1060, minHeight: 720,
    show: false, frame: false, backgroundColor: '#F3EFE4',
    title: 'svfic · 授权工作台',
    icon: path.join(__dirname, '..', 'assets', 'app-icon.png'),
    webPreferences: {
      preload, contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false,
    },
  });
  mainWindow.setMenuBarVisibility(false);
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', event => event.preventDefault());
  mainWindow.webContents.on('will-attach-webview', event => event.preventDefault());
  mainWindow.webContents.session.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  mainWindow.once('ready-to-show', () => {
    if (!process.argv.includes('--no-show')) mainWindow.show();
  });
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

const obtainedLock = app.requestSingleInstanceLock();
if (!obtainedLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!mainWindow) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  });
  app.whenReady().then(async () => {
    Menu.setApplicationMenu(null);
    store = new Store(path.join(app.getPath('userData'), 'data'));
    refreshDefaultTarget(true);
    runtimeLauncher = new RuntimeLauncher({ userData: app.getPath('userData'), helperPath: helperPath() });
    try {
      await ensureKeyring();
    } catch (error) {
      console.error('svfic keyring bootstrap failed:', error?.message || error);
    }
    registerIpc();
    createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}
