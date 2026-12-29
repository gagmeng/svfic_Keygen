'use strict';

/**
 * Main-process ownership for resident deployment to the actual Svfic folder.
 * Renderer input is limited to opaque directory choice tokens and history ids.
 * Private key material never crosses this module's public snapshots.
 */
const { DeployError } = require('./deploy');
const { inspectSource, installInPlace, launchInstalled } = require('./resident');

class DeploymentCoordinator {
  constructor(options) {
    this.readHistory = options.readHistory;
    this.resolveLicense = options.resolveLicense;
    this.emit = options.emit || (() => {});
    this.now = options.now || (() => new Date());
    this.source = null;
    this.recordId = null;
    this.phase = 'idle';
    this.progress = null;
    this.receipt = null;
    this.error = null;
    this.process = null;
    this.lastProgressAt = 0;
  }

  snapshot() {
    return {
      phase: this.phase, mode: 'resident-in-place',
      source: this.source ? {
        directory: this.source.sourceDirectory, installed: this.source.installed,
        previous: this.source.previous, adapterCompatible: this.source.adapterCompatible,
      } : null,
      recordId: this.recordId, destination: null, progress: this.progress, receipt: this.receipt, error: this.error,
      launch: this.process ? { phase: this.process.phase, pid: this.process.pid, directory: this.process.directory, error: this.process.error } : null,
    };
  }

  publish() { try { this.emit(this.snapshot()); } catch { /* presentation cannot abort deployment */ } }

  assertIdleSafely() {
    if (this.phase === 'deploying') throw new DeployError('DEPLOY_BUSY', '正在部署到原目录，请等待本次操作完成。');
    if (['stopping', 'launching'].includes(this.phase)) throw new DeployError('LAUNCH_BUSY', '正在启动或关闭本次进程，请稍候。');
    if (this.process && this.process.phase === 'running') throw new DeployError('SVFIC_RUNNING', '原目录的 Svfic 正在运行。请先关闭它，再重新部署或更换授权。');
  }

  async inspectSource(directory) {
    this.assertIdleSafely();
    const info = await inspectSource(directory);
    this.source = info;
    this.error = null;
    if (this.phase !== 'idle' && this.receipt) {
      if (info.installed && info.previous.installId === this.receipt.installId && this.recordId === this.receipt.historyId) {
        // Reopening the overview of an already verified deployment is safe.
        this.phase = 'ready';
      } else {
        this.receipt = null;
        this.phase = 'idle';
        this.progress = null;
      }
    }
    this.publish();
    return this.snapshot();
  }

  async selectLicense(recordId) {
    if (recordId !== null && (typeof recordId !== 'string' || recordId.length > 100)) throw new DeployError('DEPLOY_LICENSE_MISSING', '请选择许可证库中的记录。');
    if (this.recordId !== recordId) {
      this.assertIdleSafely();
      // Changing a selection does not erase an installed license. The view
      // returns to setup; the old receipt is simply no longer current.
      if (this.receipt && recordId !== this.receipt.historyId) {
        if (!this.source) throw new DeployError('INSTALL_REQUIRED', '请先重新检查原目录，再更换部署授权。');
        const info = await inspectSource(this.source.sourceDirectory);
        this.source = info;
        this.receipt = null;
        this.progress = null;
        this.phase = 'idle';
        this.error = null;
      }
      this.recordId = recordId;
      this.publish();
    }
    return this.snapshot();
  }

  async deploy() {
    this.assertIdleSafely();
    if (this.phase === 'ready') throw new DeployError('DEPLOY_ALREADY_COMPLETE', '部署已经完成。更换授权时请先选择另一张许可证。');
    if (!this.source) throw new DeployError('SOURCE_REQUIRED', '请先选择 Svfic v1.52 的程序目录。');
    if (!this.recordId) throw new DeployError('DEPLOY_LICENSE_MISSING', '缺少要部署的许可证。请先在签发页签发有效凭证，或从许可证库选择。');
    this.phase = 'deploying';
    this.receipt = null;
    this.error = null;
    this.progress = { stage: 'validating', message: '正在核对原目录与授权…', completedFiles: 0, totalFiles: 3, completedBytes: 0, totalBytes: 0 };
    this.publish();
    try {
      const record = this.readHistory().find(item => item.id === this.recordId);
      if (!record) throw new DeployError('DEPLOY_LICENSE_MISSING', '找不到所选许可证，请重新签发或从许可证库选择。');
      const resolved = await this.resolveLicense(record);
      this.lastProgressAt = 0;
      const receipt = await installInPlace({
        sourceDirectory: this.source.sourceDirectory,
        publicKeyPem: resolved.publicKeyPem, licenseText: record.text,
      }, {
        now: this.now(), machineId: resolved.machineId,
        onProgress: event => {
          this.progress = event;
          const stamp = Date.now();
          if (stamp - this.lastProgressAt >= 60 || event.stage !== 'staging') {
            this.lastProgressAt = stamp;
            this.publish();
          }
        },
      });
      const fresh = await inspectSource(this.source.sourceDirectory);
      if (receipt.licenseId !== record.licenseId || !fresh.installed || fresh.previous.installId !== receipt.installId) {
        throw new DeployError('SELF_CHECK_FAILED', '安装回执与当前目录信任不一致，请重新部署。');
      }
      this.source = fresh;
      this.receipt = { ...receipt, historyId: record.id };
      this.phase = 'ready';
      this.progress = { stage: 'complete', message: '原目录部署完成。以后直接启动 Svfic.exe。', completedFiles: 3, totalFiles: 3 };
      this.publish();
      return this.snapshot();
    } catch (error) {
      this.phase = 'failed';
      this.error = { code: error.code || 'DEPLOY_FAILED', message: error?.message || '原目录部署失败，请重试。' };
      try { this.source = await inspectSource(this.source.sourceDirectory); } catch { /* keep last verified directory */ }
      this.publish();
      throw error;
    }
  }

  async reset() {
    this.assertIdleSafely();
    this.process = null;
    this.error = null;
    this.receipt = null;
    this.progress = null;
    this.phase = 'idle';
    if (this.source) {
      try { this.source = await inspectSource(this.source.sourceDirectory); }
      catch (error) { this.source = null; this.error = { code: error.code || 'SOURCE_INVALID', message: error.message }; }
    }
    this.publish();
    return this.snapshot();
  }

  async launch() {
    this.assertIdleSafely();
    if (!this.receipt) throw new DeployError('INSTALL_REQUIRED', '请先把授权部署到 Svfic 原目录。');
    this.phase = 'launching';
    this.error = null;
    this.publish();
    let handle;
    try { handle = await launchInstalled(this.receipt, { now: this.now() }); }
    catch (error) {
      this.phase = 'ready';
      this.error = { code: error?.code || 'LAUNCH_FAILED', message: error?.message || '原目录程序未能启动，请重试。' };
      this.publish();
      throw error;
    }
    const process = this.process = { pid: handle.pid, directory: handle.directory, phase: 'running', error: null, handle };
    handle.completion.then(result => {
      if (process.phase !== 'stopping') {
        process.phase = result.spawnError ? 'failed' : 'exited';
        if (result.spawnError) process.error = { code: 'LAUNCH_FAILED', message: '原目录程序未能保持运行，请检查文件完整性。' };
      }
      if (this.process === process) this.publish();
    });
    this.phase = 'ready';
    this.publish();
    return this.snapshot();
  }

  async stop() {
    const process = this.process;
    if (!process || !process.handle || ['exited', 'failed', 'closed'].includes(process.phase)) return this.snapshot();
    if (process.phase === 'stopping') throw new DeployError('LAUNCH_BUSY', '正在关闭 Svfic 进程，请稍候。');
    process.phase = 'stopping';
    this.phase = 'stopping';
    this.error = null;
    this.publish();
    try {
      await process.handle.stop();
      process.phase = 'closed';
      this.phase = 'ready';
      this.error = null;
      this.publish();
      return this.snapshot();
    } catch (error) {
      this.phase = 'ready';
      if (!['exited', 'failed', 'closed'].includes(process.phase)) process.phase = 'running';
      const wrapped = error instanceof DeployError ? error : new DeployError('LAUNCH_STOP_FAILED', '无法关闭 Svfic 进程，请重试。', undefined, error);
      this.error = { code: wrapped.code, message: wrapped.message };
      this.publish();
      throw wrapped;
    }
  }

  async openFolder() {
    if (!this.receipt || this.receipt.mode !== 'resident-in-place') throw new DeployError('INSTALL_REQUIRED', '请先把授权部署到 Svfic 原目录。');
    return this.receipt.sourceDirectory;
  }
}

module.exports = { DeploymentCoordinator };
