'use strict';

const path = require('node:path');
const { DeployError } = require('./deploy');
const { DeploymentCoordinator } = require('./deployment-coordinator');
const { inspectSource } = require('./resident');

/**
 * Main-process deployment boundary. Directory paths come from native folder
 * dialogs; the renderer can only supply an existing history id or null.
 */
function installDeploymentIpc(deps) {
  const { ipcMain, dialog, shell, store, ensureKeyring, revealPrivate, keyView, resolveKey, getWindow, app } = deps;
  let deployment;
  const publish = snapshot => {
    const window = getWindow();
    if (window && !window.isDestroyed()) window.webContents.send('deploy:changed', snapshot);
  };
  const ready = (async () => {
    deployment = new DeploymentCoordinator({
      readHistory: () => store.loadHistory(),
      emit: publish,
      resolveLicense: async record => {
        const keyring = await ensureKeyring();
        const keyRecord = keyring.keys.find(key => key.id === record.keyId);
        const view = keyRecord ? keyView(keyRecord) : null;
        if (!view?.canSign) throw new DeployError('DEPLOY_KEY_UNAVAILABLE', '这张许可证的签发密钥不在当前密钥链中，或没有可用私钥。请重新签发后再部署。');
        if (keyRecord.bits !== 2048) throw new DeployError('DEPLOY_KEY_UNSUPPORTED', '原目录部署仅支持使用 RSA-2048 密钥签发的许可证。');
        const resolved = await resolveKey(keyRecord);
        return { publicKeyPem: resolved.publicKeyPem, machineId: resolved.machineId };
      },
    });
    // Read-only discovery: finding the workspace original never deploys or
    // writes it. The deploy button remains a separate explicit operation.
    const candidate = deps.getRuntimeTarget();
    if (candidate) {
      try { await deployment.inspectSource(path.dirname(candidate)); } catch { /* user can choose a supported directory */ }
    }
    return deployment;
  })();
  const guard = handler => async (_event, ...args) => {
    try { await ready; return { ok: true, data: await handler(...args) }; }
    catch (error) {
      if (error instanceof DeployError || error?.name === 'LicenseError') {
        return { ok: false, error: { code: error.code || 'DEPLOY_FAILED', message: error.message, ...(error.details?.directory ? { field: error.details.directory } : {}) } };
      }
      return { ok: false, error: { code: 'DEPLOY_FAILED', message: '原目录部署未完成，请关闭占用程序后重试。' } };
    }
  };
  ipcMain.handle('deploy:info', guard(async () => deployment.snapshot()));
  ipcMain.handle('deploy:choose-source', guard(async () => {
    await deployment.assertIdleSafely();
    if (deployment.receipt) await deployment.reset();
    const picked = await dialog.showOpenDialog(getWindow(), {
      title: '选择 Svfic v1.52 程序目录（其中的 Svfic.exe 必须未修改）',
      defaultPath: deployment.source?.sourceDirectory || (deps.getRuntimeTarget() ? path.dirname(deps.getRuntimeTarget()) : undefined),
      buttonLabel: '选择此目录', properties: ['openDirectory'],
    });
    if (picked.canceled || !picked.filePaths?.[0]) return { canceled: true, state: deployment.snapshot() };
    let directory = path.resolve(picked.filePaths[0]);
    try { directory = await require('node:fs').promises.realpath(directory); } catch { /* inspection reports missing directory */ }
    return { canceled: false, state: await deployment.inspectSource(directory) };
  }));
  ipcMain.handle('deploy:select-license', guard(async recordId => {
    await deployment.assertIdleSafely();
    const id = recordId === null || recordId === undefined ? null : recordId;
    if (id !== null && (typeof id !== 'string' || !store.loadHistory().some(record => record.id === id))) throw new DeployError('DEPLOY_LICENSE_MISSING', '请从本机许可证库选择许可证。');
    return deployment.selectLicense(id);
  }));
  ipcMain.handle('deploy:start', guard(async () => {
    await deployment.assertIdleSafely();
    return deployment.deploy();
  }));
  ipcMain.handle('deploy:reset', guard(async () => { await deployment.assertIdleSafely(); return deployment.reset(); }));
  ipcMain.handle('deploy:launch', guard(async () => deployment.launch()));
  ipcMain.handle('deploy:stop', guard(async () => deployment.stop()));
  ipcMain.handle('deploy:open-folder', guard(async () => {
    const directory = await deployment.openFolder();
    const message = await shell.openPath(directory);
    if (message) throw new DeployError('CANNOT_OPEN_FOLDER', `无法打开 Svfic 安装目录：${message}`);
    return deployment.snapshot();
  }));
  return { ready, get: () => deployment };
}

module.exports = { installDeploymentIpc };
