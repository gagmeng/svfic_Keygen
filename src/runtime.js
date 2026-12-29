'use strict';

/**
 * Owns the short-lived debugger helper and the per-launch isolated APPDATA.
 * Only a public key crosses stdin to the helper. The helper attaches solely
 * to the Svfic process it creates, patches that process's private pages, then
 * detaches before target code runs. A successful helper stays alive as the
 * target's parent/monitor until Svfic exits so leases can be collected.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { LicenseError } = require('./core/license');
const {
  RUNTIME_KEY_BYTES, RUNTIME_KEY_RVA, parseHelperLine, helperEnvironment, runtimeErrorMessage,
} = require('./core/runtime');

const START_TIMEOUT_MS = 30000;
const STOP_TIMEOUT_MS = 5000;

function terminateTree(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return;
  spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
    windowsHide: true, stdio: 'ignore', timeout: 5000,
  });
}

class RuntimeLauncher {
  constructor({ userData, helperPath }) {
    this.userData = userData;
    this.helperPath = helperPath;
    this.child = null;
    this.childClosed = null;
    this.sessionDirectory = null;
    this.startTimer = null;
    this.state = { phase: 'idle' };
    this.sessionsRoot = path.join(userData, 'runtime', 'sessions');
    this.pruneEmptySessions();
  }

  snapshot() {
    return { ...this.state };
  }

  resetStatus() {
    if (!this.child && ['failed', 'exited'].includes(this.state.phase)) this.state = { phase: 'idle' };
    return this.snapshot();
  }

  pruneEmptySessions() {
    let names;
    try { names = fs.readdirSync(this.sessionsRoot, { withFileTypes: true }); } catch { return; }
    for (const entry of names) {
      if (!entry.isDirectory()) continue;
      const directory = path.join(this.sessionsRoot, entry.name);
      try {
        if (fs.readdirSync(directory).length === 0) fs.rmdirSync(directory);
      } catch { /* a live helper or another entry still owns this directory */ }
    }
  }

  cleanupSession(session = this.sessionDirectory) {
    if (!session) return;
    // Only remove children of this launcher's own sessions directory.
    if (path.dirname(path.resolve(session)) !== path.resolve(this.sessionsRoot)) return;
    try { fs.rmSync(session, { recursive: true, force: true }); } catch { /* retry on next prune */ }
  }

  launch({ licenseText, publicKeyPem, targetPath, licenseId, recordId, fingerprint }) {
    if (this.child || ['starting', 'running', 'stopping'].includes(this.state.phase)) {
      return Promise.reject(new LicenseError('Svfic 正在运行，请先关闭当前进程，再重新启动。', 'RUNTIME_BUSY'));
    }
    if (!fs.existsSync(this.helperPath)) {
      return Promise.reject(new LicenseError('安装包缺少运行时加载器，请重新解压完整的 svfic 便携包。', 'RUNTIME_HELPER_MISSING'));
    }
    if (typeof licenseText !== 'string' || !licenseText.trim() || typeof publicKeyPem !== 'string') {
      return Promise.reject(new LicenseError('缺少启动所需的许可证或公钥。', 'RUNTIME_LICENSE_MISSING'));
    }
    let resolvedTarget;
    try { resolvedTarget = path.resolve(targetPath); } catch {
      return Promise.reject(new LicenseError('原始 Svfic.exe 的路径无效。', 'RUNTIME_TARGET_MISSING'));
    }
    if (!fs.existsSync(resolvedTarget) || !fs.statSync(resolvedTarget).isFile()) {
      return Promise.reject(new LicenseError('未找到原始 Svfic v1.52，请选择一个包含原始 Svfic.exe 的目录。', 'RUNTIME_TARGET_MISSING'));
    }
    const sessionId = `run-${Date.now()}-${crypto.randomBytes(5).toString('hex')}`;
    const session = path.join(this.sessionsRoot, sessionId);
    try {
      fs.mkdirSync(path.join(session, 'appdata', 'svfic'), { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(session, 'appdata', 'svfic', 'license.json'), licenseText, { encoding: 'utf8', mode: 0o600 });
    } catch {
      this.cleanupSession(session);
      return Promise.reject(new LicenseError('无法在 svfic 的隔离配置目录中准备本次许可证。', 'RUNTIME_SESSION'));
    }
    this.sessionDirectory = session;
    const startedAt = new Date().toISOString();
    this.state = {
      phase: 'starting', sessionId, licenseId: String(licenseId || ''), targetPath: resolvedTarget,
      recordId: String(recordId || ''), pid: null, helperPid: null, changedBytes: null, keyBytes: null, keyRva: null, startedAt,
      ...(typeof fingerprint === 'string' ? { fingerprint } : {}),
    };

    let child;
    try {
      child = spawn(this.helperPath, ['--launch', resolvedTarget], {
        cwd: path.dirname(resolvedTarget),
        env: helperEnvironment(process.env, session),
        windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch {
      this.cleanupSession(session);
      this.state = { phase: 'failed', error: { code: 'RUNTIME_HELPER_START', message: '无法启动运行时加载器。' }, startedAt };
      return Promise.reject(new LicenseError(this.state.error.message, this.state.error.code));
    }
    this.child = child;
    this.state.helperPid = Number.isInteger(child.pid) ? child.pid : null;

    return new Promise((resolve, reject) => {
      let settled = false;
      let stdout = '';
      let stderr = '';
      let helperFailure = null;
      const finish = (error, data) => {
        if (settled) return;
        settled = true;
        clearTimeout(this.startTimer);
        this.startTimer = null;
        if (error) {
          this.state = {
            phase: 'failed', pid: null, helperPid: this.state.helperPid, targetPath: resolvedTarget,
            licenseId: this.state.licenseId, recordId: this.state.recordId, startedAt, finishedAt: new Date().toISOString(), error,
          };
          reject(new LicenseError(error.message, error.code));
        } else resolve({ ...this.state, ...data });
      };
      this.childClosed = new Promise(resolveClosed => {
        child.once('close', (code, signal) => {
          clearTimeout(this.startTimer);
          this.startTimer = null;
          if (!settled) {
            const parsed = helperFailure || parseHelperLine(stdout);
            finish(helperFailure || {
              code: parsed?.error || 'RUNTIME_NO_RESULT',
              message: parsed ? runtimeErrorMessage(parsed) :
                `运行时加载器未返回结果（退出码 ${code ?? '未知'}${stderr.trim() ? `：${stderr.trim().slice(0, 140)}` : ''}）。`,
              win32: parsed?.win32,
            });
          } else if (this.state.phase === 'running' || this.state.phase === 'stopping') {
            const wasStopped = this.state.phase === 'stopping';
            this.state = {
              ...this.state, phase: 'exited', stopped: wasStopped,
              finishedAt: new Date().toISOString(), helperExitCode: code,
            };
          }
          if (this.child === child) {
            this.child = null;
            this.cleanupSession(session);
            if (this.sessionDirectory === session) this.sessionDirectory = null;
          }
          resolveClosed();
        });
      });
      child.once('error', error => {
        finish({
          code: 'RUNTIME_HELPER_START',
          message: `无法启动运行时加载器：${error?.message || '未知错误'}`,
        });
      });
      child.stdin.on('error', () => { /* helper may close stdin with a protocol error; stdout explains it */ });
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', chunk => {
        stdout += chunk;
        if (stdout.length > 65536) stdout = stdout.slice(-16384);
        if (settled) return;
        const parsed = parseHelperLine(stdout);
        if (!parsed) return;
        if (!parsed.ok) {
          // The helper has already refused the input. Let it close before
          // reporting failure so the next attempt cannot race its exit.
          helperFailure = { code: parsed.error || 'RUNTIME_HELPER_FAILED', message: runtimeErrorMessage(parsed), win32: parsed.win32 };
          return;
        }
        const pid = Number(parsed.pid);
        const changedBytes = Number(parsed.changedBytes);
        const keyBytes = Number(parsed.keyBytes);
        const keyRva = Number(parsed.keyRva);
        if (!Number.isSafeInteger(pid) || pid <= 0 || keyBytes !== RUNTIME_KEY_BYTES ||
            !Number.isInteger(changedBytes) || changedBytes <= 0 || changedBytes > RUNTIME_KEY_BYTES ||
            keyRva !== RUNTIME_KEY_RVA) {
          terminateTree(Number.isSafeInteger(pid) && pid > 0 ? pid : 0);
          finish({ code: 'RUNTIME_BAD_RECEIPT', message: '运行时加载器返回的校验结果不完整，已停止本次启动。' });
          return;
        }
        this.state = {
          ...this.state, phase: 'running', pid, changedBytes, keyBytes, keyRva,
        };
        child.unref();
        child.stdout.unref?.();
        child.stderr.unref?.();
        finish(null, { pid, changedBytes, keyBytes, keyRva, phase: 'running' });
      });
      child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4096); });
      this.startTimer = setTimeout(() => {
        if (settled) return;
        terminateTree(this.child?.pid || 0);
        finish({ code: 'RUNTIME_START_TIMEOUT', message: '启动 Svfic 超时，已取消本次启动。' });
      }, START_TIMEOUT_MS);
      child.stdin.end(publicKeyPem, 'utf8');
    });
  }

  async stop() {
    if (!this.child || !['running', 'stopping'].includes(this.state.phase)) return this.snapshot();
    if (this.state.phase === 'running') {
      this.state = { ...this.state, phase: 'stopping' };
      terminateTree(this.state.pid);
    }
    const closed = this.childClosed;
    if (closed) {
      await Promise.race([
        closed,
        new Promise(resolve => { const timer = setTimeout(resolve, STOP_TIMEOUT_MS); timer.unref?.(); }),
      ]);
    }
    if (['stopping', 'running'].includes(this.state.phase)) {
      throw new LicenseError('Svfic 尚未退出，请稍后重试或在任务管理器中结束该进程。', 'RUNTIME_STOP_TIMEOUT');
    }
    return this.snapshot();
  }
}

module.exports = { RuntimeLauncher };
