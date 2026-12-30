'use strict';

(() => {
  const api = window.certa;
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const icon = (name, className = '') =>
    `<svg class="${className}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
  const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[char]);
  const wait = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

  const state = {
    page: 'sign',
    keys: [],
    activeKeyId: null,
    history: [],
    selectedKeyId: null,
    verifyResult: null,
    output: null,
    previewStale: false,
    signedInput: '',
    dual: false,
    type: 'PRO',
    presetDays: 365,
    bits: 2048,
    pendingDelete: null,
    machineLoading: false,
    verifyMachineLoading: false,
    signing: false,
    runtime: { phase: 'idle', targetPath: '', targetExists: false },
    runtimeBusy: false,
    homepageBusy: false,
    deploy: null,
    deployBusy: false,
    pendingPlacement: null,
    placingLicense: false,
  };

  function localDate() {
    const date = new Date();
    const offset = date.getTimezoneOffset() * 60000;
    return new Date(date.getTime() - offset).toISOString().slice(0, 10);
  }

  function addDays(dateString, days) {
    const [year, month, day] = dateString.split('-').map(Number);
    return new Date(Date.UTC(year, month - 1, day + days)).toISOString().slice(0, 10);
  }

  function freshId() {
    const random = new Uint8Array(3);
    crypto.getRandomValues(random);
    const suffix = Array.from(random, byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
    return `SVFIC-${new Date().getFullYear()}-${suffix}`;
  }

  function toast(message, kind = 'success') {
    const node = document.createElement('div');
    node.className = `toast ${kind === 'error' ? 'error' : kind === 'info' ? 'info' : ''}`;
    node.innerHTML = `${icon(kind === 'error' ? 'xcircle' : kind === 'info' ? 'info' : 'checkcircle')}<span>${escapeHtml(message)}</span>`;
    $('#toastStack').appendChild(node);
    setTimeout(() => {
      node.classList.add('leaving');
      setTimeout(() => node.remove(), 200);
    }, 3300);
  }

  function errorMessage(response) {
    return response?.error?.message || '操作未完成，请重试。';
  }

  async function call(promise) {
    try {
      const response = await promise;
      return response?.ok ? response.data : Promise.reject(new Error(errorMessage(response)));
    } catch (error) {
      throw error instanceof Error ? error : new Error('无法与本地服务通信。');
    }
  }

  function checkResponse(response) {
    if (!response?.ok) throw new Error(errorMessage(response));
    return response.data;
  }

  function shortFingerprint(value) {
    return value ? `${value.slice(0, 6)}…${value.slice(-4)}` : '—';
  }

  function formatTimestamp(value, withTime = true) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '—';
    const formatter = new Intl.DateTimeFormat('zh-CN', {
      year: 'numeric', month: '2-digit', day: '2-digit',
      ...(withTime ? { hour: '2-digit', minute: '2-digit', hour12: false } : {}),
    });
    return formatter.format(date);
  }

  function isExpired(value) {
    const expiry = Date.parse(`${value}T23:59:59Z`);
    return !Number.isFinite(expiry) || Date.now() > expiry;
  }

  function currentKey() {
    return state.keys.find(key => key.id === state.activeKeyId) || null;
  }

  /* ── Window and navigation ─────────────────────────── */
  $('#winMin').addEventListener('click', () => api.window.minimize());
  $('#winMax').addEventListener('click', () => api.window.toggleMaximize());
  $('#winClose').addEventListener('click', () => api.window.close());
  const pageTitles = { sign: '签发许可', verify: '验证许可', library: '许可证库', keys: '密钥管理', deploy: '原目录部署' };

  function navigate(page) {
    if (!Object.prototype.hasOwnProperty.call(pageTitles, page)) return;
    state.page = page;
    for (const item of $$('.nav-item')) {
      const active = item.dataset.page === page;
      item.classList.toggle('active', active);
      if (active) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    }
    for (const view of $$('.view')) {
      const active = view.dataset.view === page;
      view.classList.toggle('active', active);
      view.hidden = !active;
    }
    $('#crumb').textContent = pageTitles[page];
    $('#pageScroller').scrollTop = 0;
    if (page === 'library') renderLibrary();
    if (page === 'keys') renderKeys();
    if (page === 'deploy') renderDeploy();
  }
  $$('.nav-item').forEach(button => button.addEventListener('click', () => navigate(button.dataset.page)));
  $$('[data-goto-sign]').forEach(button => button.addEventListener('click', () => navigate('sign')));

  /* ── Form state and preview ─────────────────────────── */
  function setError(id, message) {
    const node = $(`#${id}Error`);
    const field = $(`#${id}`);
    if (node) node.textContent = message || '';
    if (field instanceof HTMLInputElement) {
      field.setAttribute('aria-invalid', message ? 'true' : 'false');
      field.closest('.input-shell')?.classList.toggle('invalid', Boolean(message));
    }
  }

  function readForm() {
    return {
      licenseId: $('#licenseId').value.trim(),
      type: state.type,
      issued: $('#issued').value,
      expires: $('#expires').value,
      machineIds: state.dual ? [$('#machine1').value, $('#machine2').value] : [$('#machine1').value],
    };
  }

  function clearOutput() {
    state.output = null;
    state.signedInput = '';
    state.previewStale = false;
    $('#previewOutput').hidden = true;
    $('#previewOutput').textContent = '';
    $('#outputPlaceholder').hidden = false;
    $('#outputBody').classList.remove('has-output');
    $('#outputSize').textContent = '尚未生成';
    $('#copyLicense').disabled = true;
    $('#exportLicense').disabled = true;
    $('#previewDeployLink').classList.toggle('available', Boolean(state.output));
    setPreviewStatus();
  }

  /* ── Runtime launch (left panel, beneath the signed form) ── */
  function setText(id, text) {
    const node = $(id);
    const value = String(text ?? '');
    if (node.textContent !== value) node.textContent = value;
  }

  function runtimeBlockReason() {
    if (!state.output) return '签发有效许可证后，可在这里启动 Svfic。';
    if (state.output.key?.id !== state.activeKeyId) return '当前签发密钥已更改，请使用所选密钥重新签发。';
    const key = currentKey();
    if (!key) return '没有可用的签发密钥，请先选择或创建密钥。';
    if (key.bits !== 2048) return `运行时启动仅支持 RSA-2048；当前密钥为 ${key.bits} 位，请改用 2048 位密钥签发。`;
    if (isExpired(state.output.license.expires)) return '这张许可证已过期，请签发有效凭证后启动。';
    if (!state.runtime.targetExists) return '请先选择未修改的 Svfic v1.52 的 Svfic.exe。';
    return '';
  }

  function applyRuntime(next) {
    if (!next || typeof next !== 'object') return;
    state.runtime = { ...state.runtime, ...next };
    renderRuntimeCard();
  }

  function renderRuntimeCard() {
    const card = $('#runtimeCard');
    if (!card) return;
    const runtime = state.runtime;
    const phase = runtime.phase || 'idle';
    const active = ['starting', 'running', 'stopping'].includes(phase);
    const blocker = runtimeBlockReason();
    card.dataset.phase = phase;
    setText('#runtimeTargetPath', runtime.targetExists ? runtime.targetPath : runtime.targetPath ? `${runtime.targetPath}（未找到）` : '尚未找到原始 Svfic v1.52');
    $('#runtimeTargetPath').title = runtime.targetPath || '';
    const choose = $('#chooseRuntimeTarget');
    choose.disabled = state.runtimeBusy || active;
    choose.textContent = runtime.targetExists ? '更换程序…' : '选择 Svfic.exe';
    const action = $('#runtimeAction');
    let status;
    let detail;
    let label = '启动 Svfic';
    let glyph = 'play';
    let kind = 'primary';
    let disabled = state.runtimeBusy;
    if (phase === 'running') {
      status = `Svfic 正在运行 · PID ${runtime.pid}`;
      detail = `仅替换进程内存公钥 ${runtime.changedBytes} / ${runtime.keyBytes} 字节；原始文件未修改。`;
      label = state.runtimeBusy ? '正在关闭…' : '关闭 Svfic';
      glyph = 'stop';
      kind = 'secondary';
      disabled = state.runtimeBusy;
    } else if (phase === 'starting') {
      status = '正在准备运行时…';
      detail = '正在校验原始文件，并为本次启动准备隔离的许可证。';
      label = '启动中…';
      disabled = true;
    } else if (phase === 'stopping') {
      status = '正在关闭 Svfic…';
      detail = '正在等待目标进程退出并清理本次临时许可证。';
      label = '正在关闭…';
      glyph = 'stop';
      kind = 'secondary';
      disabled = true;
    } else if (phase === 'failed' && runtime.error?.message) {
      status = '启动未完成';
      detail = runtime.error.message;
      label = '重试启动';
      glyph = 'refresh';
      disabled = disabled || Boolean(blocker);
    } else if (phase === 'exited') {
      status = runtime.stopped ? 'Svfic 已关闭' : 'Svfic 已退出';
      detail = blocker || '临时许可证已清理，可再次启动这同一张凭证。';
      label = '再次启动';
      glyph = 'refresh';
      disabled = disabled || Boolean(blocker);
    } else {
      status = blocker ? '运行时启动' : '许可证已就绪';
      detail = blocker || '使用这张凭证启动原始 Svfic v1.52，公钥仅写入进程内存。';
      disabled = disabled || Boolean(blocker);
    }
    action.className = `btn ${kind} runtime-action`;
    action.disabled = disabled;
    setText('#runtimeActionLabel', label);
    setText('#runtimeStatus', status);
    setText('#runtimeDetail', detail);
    $('#runtimeActionIcon').setAttribute('href', `#i-${glyph}`);
  }

  let runtimePolling = false;
  async function refreshRuntime() {
    if (state.runtimeBusy || runtimePolling) return;
    runtimePolling = true;
    try {
      const response = await api.runtime.info();
      if (response?.ok) applyRuntime(response.data);
    } catch { /* app is closing or the bridge is unavailable */ }
    finally { runtimePolling = false; }
  }
  setInterval(refreshRuntime, 850);

  $('#runtimeAction').addEventListener('click', async () => {
    if (state.runtimeBusy) return;
    if (state.runtime.phase === 'running') {
      state.runtimeBusy = true;
      renderRuntimeCard();
      try {
        const next = await call(api.runtime.stop());
        applyRuntime(next);
        toast('Svfic 已关闭，临时许可证已清理', 'info');
      } catch (error) {
        toast(`关闭失败：${error.message}`, 'error');
      } finally {
        state.runtimeBusy = false;
        await refreshRuntime();
        renderRuntimeCard();
      }
      return;
    }
    const blocker = runtimeBlockReason();
    if (blocker) {
      toast(blocker, 'error');
      return;
    }
    const recordId = state.output.record.id;
    state.runtimeBusy = true;
    renderRuntimeCard();
    try {
      const next = await call(api.runtime.launch({ recordId }));
      applyRuntime(next);
      toast('已启动 Svfic。本次验证公钥仅替换在目标进程内存中。');
    } catch (error) {
      toast(`启动未完成：${error.message}`, 'error');
    } finally {
      state.runtimeBusy = false;
      await refreshRuntime();
      renderRuntimeCard();
    }
  });

  $('#chooseRuntimeTarget').addEventListener('click', async () => {
    if (state.runtimeBusy) return;
    state.runtimeBusy = true;
    renderRuntimeCard();
    try {
      const next = await call(api.runtime.chooseTarget());
      if (!next.canceled) {
        applyRuntime(next);
        toast('已选择运行时目标：原始 Svfic v1.52', 'info');
      }
    } catch (error) {
      toast(`选择程序失败：${error.message}`, 'error');
    } finally {
      state.runtimeBusy = false;
      await refreshRuntime();
      renderRuntimeCard();
    }
  });

  function setPreviewStatus() {
    const node = $('#previewStatus');
    node.classList.remove('pending', 'issued', 'stale');
    if (state.previewStale) {
      node.classList.add('stale');
      node.innerHTML = '<span class="dot"></span>内容已修改';
    } else if (state.output) {
      node.classList.add('issued');
      node.innerHTML = `<span class="dot"></span>${isExpired(state.output.license.expires) ? '已签发 · 已过期' : '已签发'}`;
    } else {
      node.classList.add('pending');
      node.innerHTML = '<span class="dot"></span>待签发';
    }
  }

  function updatePreview() {
    const input = readForm();
    const key = currentKey();
    $('#passType').textContent = input.type;
    $('#passId').textContent = input.licenseId || 'SVFIC-—';
    $('#passExpiry').textContent = input.expires || '—';
    const pass = $('#licensePass');
    pass.classList.remove('tone-pro', 'tone-team', 'tone-enterprise');
    pass.classList.add(`tone-${input.type.toLowerCase()}`);
    $('#previewDevices').textContent = state.dual ? '2 台设备' : '1 台设备';
    $('#previewKey').textContent = key ? `${key.label} · RSA ${key.bits}` : '尚未选择';
    $('#previewFingerprint').textContent = key ? shortFingerprint(key.spkiFingerprint) : '—';
    $('#previewFingerprint').title = key?.spkiFingerprint || '';
    $('#signingKeyName').textContent = key ? `${key.label} · ${key.bits} 位` : '未选择签名密钥';
    const sealIcon = $('#passSealIcon');
    sealIcon.setAttribute('href', isExpired(input.expires) ? '#i-clock' : '#i-checkcircle');
    // Keep the preview tied to the exact content that was signed. Restoring a
    // changed field to its original value makes the existing signature current again.
    if (state.output) state.previewStale = JSON.stringify(input) !== state.signedInput;
    setPreviewStatus();
    renderRuntimeCard();
  }

  function markModified() {
    if (state.output) state.previewStale = true;
    updatePreview();
  }

  function resetForm() {
    const issued = localDate();
    $('#licenseId').value = freshId();
    $('#issued').value = issued;
    $('#expires').value = addDays(issued, 365);
    $('#machine2').value = '';
    $('#machine1').value = '';
    $('#expires').dataset.manual = '';
    state.presetDays = 365;
    state.dual = false;
    state.type = 'PRO';
    $('#dualToggle').setAttribute('aria-checked', 'false');
    $('#dualField').hidden = true;
    $$('#typeSegment button').forEach(button => {
      const active = button.dataset.type === 'PRO';
      button.classList.toggle('active', active);
      button.setAttribute('aria-checked', String(active));
    });
    $$('#presetSegment button').forEach(button => button.classList.toggle('active', button.dataset.days === '365'));
    ['licenseId', 'issued', 'expires', 'machine1', 'machine2'].forEach(id => setError(id, ''));
    $('#dateError').textContent = '';
    $('#machineError').textContent = '';
    clearOutput();
    updatePreview();
  }

  function setMachineError(message) {
    $('#machineError').textContent = message || '';
    for (const id of ['machine1', 'machine2']) {
      $(`#${id}`).closest('.input-shell').classList.toggle('invalid', Boolean(message));
      $(`#${id}`).setAttribute('aria-invalid', String(Boolean(message)));
    }
  }

  $('#licenseId').addEventListener('input', () => { setError('licenseId', ''); markModified(); });
  // A corrected field should show its normal focus ring immediately, rather
  // than retaining the red error treatment until the next submit. Blur still
  // runs the field's native constraint validation.
  $('#machine1').addEventListener('input', () => $('#machine1').setAttribute('aria-invalid', 'false'));
  $('#machine2').addEventListener('input', () => $('#machine2').setAttribute('aria-invalid', 'false'));
  $('#regenId').addEventListener('click', () => {
    $('#licenseId').value = freshId();
    setError('licenseId', '');
    markModified();
  });
  $$('#typeSegment button').forEach(button => button.addEventListener('click', () => {
    state.type = button.dataset.type;
    $$('#typeSegment button').forEach(item => {
      const active = item === button;
      item.classList.toggle('active', active);
      item.setAttribute('aria-checked', String(active));
    });
    markModified();
  }));
  $$('#presetSegment button').forEach(button => button.addEventListener('click', () => {
    state.presetDays = Number(button.dataset.days);
    const issued = $('#issued').value;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(issued)) return;
    $('#expires').value = addDays(issued, state.presetDays);
    $('#expires').dataset.manual = '';
    $$('#presetSegment button').forEach(item => item.classList.toggle('active', item === button));
    $('#dateError').textContent = '';
    $('#expires').closest('.date-shell')?.classList.remove('invalid');
    markModified();
  }));
  $('#issued').addEventListener('change', () => {
    const issued = $('#issued').value;
    if (/^\d{4}-\d{2}-\d{2}$/.test(issued) && state.presetDays && !$('#expires').dataset.manual) {
      $('#expires').value = addDays(issued, state.presetDays);
    }
    $('#dateError').textContent = '';
    markModified();
  });
  $('#expires').addEventListener('change', () => {
    $('#expires').dataset.manual = 'true';
    $$('#presetSegment button').forEach(item => item.classList.remove('active'));
    $('#dateError').textContent = '';
    markModified();
  });
  $('#dualToggle').addEventListener('click', () => {
    const toggle = $('#dualToggle');
    state.dual = !state.dual;
    toggle.setAttribute('aria-checked', String(state.dual));
    $('#dualField').hidden = !state.dual;
    if (!state.dual) {
      $('#machine2').value = '';
    }
    setMachineError('');
    markModified();
  });
  for (const id of ['machine1', 'machine2']) {
    $(`#${id}`).addEventListener('input', () => { setMachineError(''); markModified(); });
  }
  $('#resetForm').addEventListener('click', () => { resetForm(); toast('表单已重置为新许可证草稿', 'info'); });

  function validateSignInput(input) {
    let valid = true;
    const id = input.licenseId;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$/.test(id)) {
      setError('licenseId', id ? '请输入 1–31 位字母、数字或 . _ -，以字母或数字开头。' : '请填写授权编号。');
      valid = false;
    } else setError('licenseId', '');
    const datePattern = /^\d{4}-\d{2}-\d{2}$/;
    if (!datePattern.test(input.issued) || !datePattern.test(input.expires)) {
      $('#dateError').textContent = '请完整选择签发日期和到期日期。';
      valid = false;
    } else if (input.issued < '1970-01-01' || input.expires > '2099-12-31' || input.expires < input.issued) {
      $('#dateError').textContent = input.expires < input.issued ? '到期日期不能早于签发日期。' : '日期需在 1970 至 2099 年之间。';
      valid = false;
    } else {
      // Reject rollover dates such as February 30 even though the browser may normalise them.
      const validCalendar = value => {
        const [year, month, day] = value.split('-').map(Number);
        const real = new Date(Date.UTC(year, month - 1, day));
        return real.getUTCFullYear() === year && real.getUTCMonth() === month - 1 && real.getUTCDate() === day;
      };
      if (!validCalendar(input.issued) || !validCalendar(input.expires)) {
        $('#dateError').textContent = '签发和到期日期必须是有效的日历日期。';
        valid = false;
      } else $('#dateError').textContent = '';
    }
    const machines = input.machineIds.map(value => value.trim());
    if (machines.some(value => !/^[a-fA-F0-9]{64}$/.test(value))) {
      setMachineError('机器码应为完整的 64 位十六进制设备指纹。');
      valid = false;
    } else if (machines.length === 2 && machines[0].toLowerCase() === machines[1].toLowerCase()) {
      setMachineError('双机授权的两个机器码不能相同。请填写另一台设备的指纹。');
      valid = false;
    } else setMachineError('');
    return valid;
  }

  async function readHardware(button, target, errorSetter) {
    if (state.machineLoading) return null;
    state.machineLoading = true;
    const original = button.innerHTML;
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span>读取中';
    try {
      const result = await call(api.machine.local());
      $(`#${target}`).value = result.machineId;
      errorSetter('');
      markModified();
      return result.machineId;
    } catch (error) {
      errorSetter(error.message);
      toast(`读取机器码失败：${error.message}`, 'error');
      return null;
    } finally {
      state.machineLoading = false;
      button.disabled = false;
      button.innerHTML = original;
    }
  }

  $('#readMachine').addEventListener('click', () => readHardware($('#readMachine'), 'machine1', setMachineError));

  $('#signForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (state.signing) return;
    const input = readForm();
    if (!validateSignInput(input)) {
      toast('请先检查表单中标记的内容', 'error');
      return;
    }
    if (!currentKey()) {
      toast('没有可用的签名密钥，请先到密钥管理导入或创建。', 'error');
      navigate('keys');
      return;
    }
    state.signing = true;
    const button = $('#signButton');
    button.disabled = true;
    const original = button.innerHTML;
    button.innerHTML = '<span class="spinner"></span><span>正在计算签名…</span>';
    try {
      const result = await call(api.license.sign({ ...input, keyId: state.activeKeyId }));
      state.output = result;
      $('#previewDeployLink').classList.add('available');
      state.signedInput = JSON.stringify(input);
      state.previewStale = false;
      state.history = [result.record, ...state.history].slice(0, 80);
      $('#navCount').textContent = String(state.history.length);
      $('#previewOutput').textContent = result.text;
      $('#previewOutput').hidden = false;
      $('#outputPlaceholder').hidden = true;
      $('#outputBody').classList.add('has-output');
      $('#outputSize').textContent = `${new Blob([result.text]).size.toLocaleString('zh-CN')} bytes · Base64 签名`;
      $('#copyLicense').disabled = false;
      $('#exportLicense').disabled = false;
      setPreviewStatus();
      renderRuntimeCard();
      refreshDeploySelection();
      toast(isExpired(result.license.expires) ? '已签发。到期日期已过，仅作为历史样本。' : '许可证已签发，并保存到许可证库', isExpired(result.license.expires) ? 'info' : 'success');
    } catch (error) {
      toast(`签发失败：${error.message}`, 'error');
    } finally {
      state.signing = false;
      button.disabled = false;
      button.innerHTML = original;
    }
  });

  async function copyOutput() {
    if (!state.output) return;
    try {
      await call(api.clipboard.writeText(state.output.text));
      toast('许可证文本已复制到剪贴板');
    } catch (error) {
      toast(`复制失败：${error.message}`, 'error');
    }
  }

  $('#copyLicense').addEventListener('click', copyOutput);
  $('#exportLicense').addEventListener('click', () => {
    if (state.output) exportLicense(state.output.text);
  });

  async function exportLicense(text) {
    try {
      const result = await call(api.files.exportLicense({ text }));
      if (result.canceled) return;
      const fileName = result.filePath.split(/[\\/]/).pop();
      if (result.alreadyInPlace) {
        toast(`授权已导出到 Svfic 查找的路径：${fileName}`);
        return;
      }
      state.pendingPlacement = { text, fileName, svficPath: result.svficPath };
      $('#placeLicenseFileName').textContent = fileName;
      $('#placeLicenseTarget').textContent = result.svficPath;
      $('#placeLicenseTarget').title = result.svficPath;
      $('#placeLicenseError').textContent = '';
      openDialog($('#placeLicenseDialog'));
    } catch (error) {
      toast(`导出失败：${error.message}`, 'error');
    }
  }

  $('#confirmPlaceLicense').addEventListener('click', async () => {
    const pending = state.pendingPlacement;
    if (!pending || state.placingLicense) return;
    const button = $('#confirmPlaceLicense');
    const original = button.innerHTML;
    state.placingLicense = true;
    button.disabled = true;
    button.innerHTML = '<span class="spinner"></span><span>正在放入…</span>';
    $('#placeLicenseError').textContent = '';
    try {
      const result = await call(api.files.placeLicense({ text: pending.text }));
      state.pendingPlacement = null;
      state.placingLicense = false;
      closeDialog($('#placeLicenseDialog'));
      toast(`授权已放入 Svfic 授权目录：${result.filePath}`, 'info');
    } catch (error) {
      const message = `放入失败：${error.message}`;
      $('#placeLicenseError').textContent = message;
      toast(message, 'error');
    } finally {
      state.placingLicense = false;
      button.disabled = false;
      button.innerHTML = original;
    }
  });
  $('#placeLicenseDialog').addEventListener('close', () => {
    if (!state.pendingPlacement) return;
    const fileName = state.pendingPlacement.fileName;
    state.pendingPlacement = null;
    if (!state.placingLicense) toast(`授权已导出为 ${fileName}，尚未放入 Svfic 授权目录`, 'info');
  });
  $('#placeLicenseDialog').addEventListener('cancel', event => {
    if (state.placingLicense) event.preventDefault();
  });

  /* ── Keys and key dialogs ───────────────────────────── */
  function renderSigningKey() {
    updatePreview();
    const select = $('#verifyKey');
    const previous = select.value;
    select.innerHTML = state.keys.map(key => `<option value="${escapeHtml(key.id)}">${escapeHtml(key.label)} · RSA ${key.bits} · ${shortFingerprint(key.spkiFingerprint)}</option>`).join('');
    if (state.keys.some(key => key.id === previous)) select.value = previous;
    else if (currentKey()) select.value = currentKey().id;
  }

  function keyIdFromDialog(dialog) {
    return dialog.querySelector('[data-key-id]')?.dataset.keyId || null;
  }

  function dialogKeyActions(container) {
    $$('[data-key-id]', container).forEach(button => button.addEventListener('click', async () => {
      const id = button.dataset.keyId;
      const action = button.dataset.keyAction;
      try {
        if (action === 'select') {
          state.selectedKeyId = id;
          renderKeys();
        } else if (action === 'active') {
          applyKeyring(checkResponse(await api.keys.setActive(id)));
          toast('已设为当前签发密钥');
        } else if (action === 'public' || action === 'private') {
          const result = await call(action === 'public' ? api.keys.exportPublic(id) : api.keys.exportPrivate(id));
          if (!result.canceled) toast(`已导出${action === 'public' ? '公钥' : '私钥'}：${result.filePath.split(/[\\/]/).pop()}`, action === 'private' ? 'info' : 'success');
        }
      } catch (error) {
        toast(`操作失败：${error.message}`, 'error');
      }
    }));
  }

  function applyKeyring(keyring) {
    state.keys = keyring.keys;
    state.activeKeyId = keyring.activeKeyId;
    if (!state.selectedKeyId || !state.keys.some(key => key.id === state.selectedKeyId)) {
      state.selectedKeyId = state.activeKeyId || state.keys[0]?.id || null;
    }
    renderSigningKey();
    renderKeys();
  }

  function renderKeys() {
    const list = $('#keyList');
    $('#keyCount').textContent = `${state.keys.length} 个公钥`;
    if (!state.selectedKeyId || !state.keys.some(key => key.id === state.selectedKeyId)) {
      state.selectedKeyId = state.activeKeyId || state.keys[0]?.id || null;
    }
    list.innerHTML = state.keys.map(key => {
      let badge = key.canSign ? '<span class="key-badge signable">可签发</span>' : '<span class="key-badge verify">仅验证</span>';
      if (key.id === state.activeKeyId) badge += '<span class="key-badge active">当前使用</span>';
      return `<button type="button" class="key-card${key.id === state.selectedKeyId ? ' selected' : ''}" data-key-id="${escapeHtml(key.id)}" data-key-action="select" aria-pressed="${key.id === state.selectedKeyId}">
        <span class="key-icon${key.official ? ' official' : ''}">${icon(key.official ? 'shield' : 'key')}</span>
        <span class="key-copy"><strong>${escapeHtml(key.label)}</strong><small>RSA-${key.bits} · ${shortFingerprint(key.spkiFingerprint)}</small></span>
        <span class="key-meta">${badge}</span>
      </button>`;
    }).join('');
    const key = state.keys.find(item => item.id === state.selectedKeyId);
    $('#keyDetailEmpty').hidden = Boolean(key);
    $('#keyDetail').hidden = !key;
    if (key) {
      $('#keyAvatar').classList.toggle('official', key.official);
      $('#keyAvatar').innerHTML = icon(key.official ? 'shield' : 'key');
      $('#keyKicker').textContent = key.official ? 'VERIFICATION KEY' : key.canSign ? 'SIGNING KEY' : 'PUBLIC KEY';
      $('#keyDetailName').textContent = key.label;
      let tags = `<span>RSA-${key.bits}</span><span>${key.canSign ? '可签发' : '仅验证公钥'}</span>`;
      if (key.id === state.activeKeyId) tags += '<span>当前签发密钥</span>';
      $('#keyDetailTags').innerHTML = tags;
      $('#keyDetailFingerprint').textContent = key.spkiFingerprint;
      $('#keyCreated').textContent = formatTimestamp(key.createdAt, false);
      $('#keyProtection').textContent = key.protection === 'os' ? '系统钥匙串加密' : key.protection === 'file' ? '本地 PEM 存储' : '仅保存公钥';
      const notice = $('#keyNotice');
      notice.classList.toggle('warn', !key.canSign);
      notice.innerHTML = `${icon('info')}<p>${key.canSign
        ? key.official ? '这是目标应用的验证公钥。签发的新许可证会绑定到这把密钥对应的公钥。' : '这把密钥可以在本机签名。请将对应公钥随应用一起分发，并妥善备份私钥。'
        : '这把密钥只有公钥，可用于验证现有许可证。若要签发，请导入与之配对的 RSA 私钥。'}</p>`;
      $('#setActiveKey').disabled = !key.canSign;
      $('#setActiveKey').innerHTML = `${icon('checkcircle')}<span>${key.id === state.activeKeyId ? '当前签发密钥' : '设为签发密钥'}</span>`;
      $('#exportPublicKey').innerHTML = `${icon('export')}导出公钥`;
      $('#exportPrivateKey').innerHTML = `${icon('export')}导出私钥`;
      $('#exportPrivateKey').disabled = !key.canSign;
      $('#exportPrivateKey').hidden = !key.canSign;
      $('#keyDetailPanel').dataset.selectedKey = key.id;
    }
    dialogKeyActions(list);
    dialogKeyActions($('#keyDetail'));
  }

  function openDialog(dialog) {
    if (!dialog.open) dialog.showModal();
  }
  function closeDialog(dialog) {
    if (dialog.id === 'placeLicenseDialog' && state.placingLicense) return;
    if (dialog.open) dialog.close();
  }
  $$('[data-close-dialog]').forEach(button => button.addEventListener('click', () => closeDialog($(`#${button.dataset.closeDialog}`))));
  for (const dialog of $$('.sheet-dialog')) {
    dialog.addEventListener('click', event => { if (event.target === dialog) closeDialog(dialog); });
  }

  $('#openGenerate').addEventListener('click', () => {
    $('#newKeyLabel').value = '';
    $('#createKeyError').textContent = '';
    state.bits = 2048;
    $$('#bitsSegment button').forEach(button => {
      const active = button.dataset.bits === '2048';
      button.classList.toggle('active', active);
      button.setAttribute('aria-checked', String(active));
    });
    openDialog($('#createDialog'));
    setTimeout(() => $('#newKeyLabel').focus(), 80);
  });
  $$('#bitsSegment button').forEach(button => button.addEventListener('click', () => {
    state.bits = Number(button.dataset.bits);
    $$('#bitsSegment button').forEach(item => {
      const active = item === button;
      item.classList.toggle('active', active);
      item.setAttribute('aria-checked', String(active));
    });
  }));
  $('#createKeyForm').addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('#createKeySubmit');
    const errorNode = $('#createKeyError');
    errorNode.textContent = '';
    if (button.disabled) return;
    button.disabled = true;
    const original = button.innerHTML;
    button.innerHTML = `<span class="spinner"></span><span>正在生成 ${state.bits} 位密钥…</span>`;
    try {
      const keyring = await call(api.keys.generate({ label: $('#newKeyLabel').value, bits: state.bits }));
      applyKeyring(keyring);
      state.selectedKeyId = keyring.createdKeyId;
      renderKeys();
      closeDialog($('#createDialog'));
      toast(`RSA-${keyring.keys.find(key => key.id === keyring.createdKeyId).bits} 签名密钥已创建并启用`);
    } catch (error) {
      errorNode.textContent = error.message;
    } finally {
      button.disabled = false;
      button.innerHTML = original;
    }
  });
  $('#openImport').addEventListener('click', () => {
    $('#importPem').value = '';
    $('#importLabel').value = '';
    $('#importKeyError').textContent = '';
    $('#importPem').classList.remove('invalid');
    openDialog($('#importDialog'));
    setTimeout(() => $('#importPem').focus(), 80);
  });
  $('#pickPrivateFile').addEventListener('click', () => { $('#privateFile').value = ''; $('#privateFile').click(); });
  $('#privateFile').addEventListener('change', async event => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      if (file.size > 32768) throw new Error('私钥文件超过 32 KB 限制。');
      $('#importPem').value = await file.text();
      $('#importKeyError').textContent = '';
      $('#importPem').classList.remove('invalid');
    } catch (error) {
      $('#importKeyError').textContent = error.message || '无法读取所选文件。';
    }
  });
  $('#importPem').addEventListener('input', () => { $('#importKeyError').textContent = ''; $('#importPem').classList.remove('invalid'); });
  $('#importKeyForm').addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('#importKeySubmit');
    const errorNode = $('#importKeyError');
    if (button.disabled) return;
    errorNode.textContent = '';
    button.disabled = true;
    const original = button.innerHTML;
    button.innerHTML = '<span class="spinner"></span><span>正在验证私钥…</span>';
    try {
      const keyring = await call(api.keys.importPrivate({ pem: $('#importPem').value, label: $('#importLabel').value }));
      applyKeyring(keyring);
      state.selectedKeyId = keyring.activeKeyId;
      renderKeys();
      $('#importPem').value = '';
      closeDialog($('#importDialog'));
      toast('私钥已安全保存，并设为当前签发密钥');
    } catch (error) {
      errorNode.textContent = error.message;
      $('#importPem').classList.add('invalid');
    } finally {
      button.disabled = false;
      button.innerHTML = original;
    }
  });
  $('#setActiveKey').addEventListener('click', async () => {
    const id = $('#keyDetailPanel').dataset.selectedKey;
    if (!id) return;
    try {
      applyKeyring(await call(api.keys.setActive(id)));
      toast('已设为当前签发密钥');
    } catch (error) { toast(error.message, 'error'); }
  });
  $('#exportPublicKey').addEventListener('click', async () => {
    try {
      const result = await call(api.keys.exportPublic($('#keyDetailPanel').dataset.selectedKey));
      if (!result.canceled) toast(`已导出公钥：${result.filePath.split(/[\\/]/).pop()}`);
    } catch (error) { toast(`导出失败：${error.message}`, 'error'); }
  });
  $('#exportPrivateKey').addEventListener('click', async () => {
    try {
      const result = await call(api.keys.exportPrivate($('#keyDetailPanel').dataset.selectedKey));
      if (!result.canceled) toast(`已导出私钥：${result.filePath.split(/[\\/]/).pop()}，请妥善保管`, 'info');
    } catch (error) { toast(`导出失败：${error.message}`, 'error'); }
  });

  /* ── Verification ───────────────────────────────────── */
  $('#pickLicense').addEventListener('click', () => { $('#verifyFile').value = ''; $('#verifyFile').click(); });
  $('#verifyFile').addEventListener('change', async event => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      if (file.size > 65536) throw new Error('许可证文件超过 64 KB 限制。');
      $('#verifyInput').value = await file.text();
      state.verifyResult = null;
      $('#resultContent').hidden = true;
      $('#resultEmpty').hidden = false;
      $('#verifyInput').classList.remove('invalid');
      toast('已载入许可证文件，点击“开始验证”查看结果', 'info');
    } catch (error) {
      toast(`读取失败：${error.message || '无法读取文件'}`, 'error');
    }
  });
  $('#verifyInput').addEventListener('input', () => {
    state.verifyResult = null;
    $('#verifyInput').classList.remove('invalid');
    $('#resultContent').hidden = true;
    $('#resultEmpty').hidden = false;
  });
  function setVerifyMachineError(message) {
    $('#verifyMachineError').textContent = message || '';
    $('#verifyMachine').classList.toggle('invalid', Boolean(message));
    $('#verifyMachine').closest('.input-shell').classList.toggle('invalid', Boolean(message));
  }
  $('#verifyMachine').addEventListener('input', () => setVerifyMachineError(''));
  $('#verifyLocal').addEventListener('click', () => readHardware($('#verifyLocal'), 'verifyMachine', setVerifyMachineError));

  function checkRow(row, status) {
    const stateLabels = { pass: '通过', fail: '未通过', skipped: '未比对' };
    // The core verifier returns booleans for format/signature and status strings
    // for machine/period. Normalise both shapes at the presentation boundary.
    if (status === true) status = 'pass';
    if (status === false) status = 'fail';
    const glyph = status === 'pass' ? 'check' : status === 'fail' ? 'close' : 'min';
    row.classList.toggle('fail', status === 'fail');
    row.classList.toggle('skipped', status === 'skipped');
    $('.check-glyph svg use', row).setAttribute('href', `#i-${glyph}`);
    $('.check-state', row).textContent = stateLabels[status] || '—';
  }

  function showVerification(result) {
    state.verifyResult = result;
    $('#resultEmpty').hidden = true;
    const content = $('#resultContent');
    content.hidden = false;
    content.classList.toggle('invalid', !result.valid);
    $('#resultIcon').setAttribute('href', result.valid ? '#i-check' : '#i-alert');
    const titles = { 1: '文档无法解析', 2: '许可证已过期', 3: '设备不匹配', 4: '签名无效' };
    $('#resultCode').textContent = `VERIFICATION · CODE ${result.code}`;
    $('#resultTitle').textContent = result.valid ? '验证通过' : titles[result.code] || '验证未通过';
    $('#resultReason').textContent = result.reason;
    for (const row of $$('.check-row', content)) {
      // `false` is a real failed check; only a missing value means "not checked".
      checkRow(row, result.checks?.[row.dataset.check] ?? 'skipped');
    }
    const doc = result.document || {};
    let shownId = doc.license_id || '';
    let shownExpires = doc.expires || '';
    let shownType = doc.type || '';
    if (!shownId && !shownExpires) {
      try {
        const raw = JSON.parse($('#verifyInput').value);
        shownId = typeof raw.license_id === 'string' ? raw.license_id : '';
        shownExpires = typeof raw.expires === 'string' ? raw.expires : '';
        shownType = typeof raw.type === 'string' ? raw.type : '';
      } catch { /* malformed documents show dashes */ }
    }
    $('#summaryId').textContent = shownId || '—';
    $('#summaryType').textContent = shownType || '—';
    $('#summaryExpires').textContent = shownExpires || '—';
    $('#summaryId').title = shownId;
    $('#summaryExpires').title = shownExpires;
  }

  $('#verifyButton').addEventListener('click', async () => {
    const button = $('#verifyButton');
    if (button.disabled) return;
    const text = $('#verifyInput').value.trim();
    if (!text) {
      $('#verifyInput').classList.add('invalid');
      toast('请先粘贴许可证内容或选择许可证文件', 'error');
      return;
    }
    const machineId = $('#verifyMachine').value.trim();
    setVerifyMachineError('');
    if (machineId && !/^[a-fA-F0-9]{64}$/.test(machineId.replace(/\s+/g, ''))) {
      setVerifyMachineError('比对机器码应为 64 位十六进制指纹；也可留空只验证签名与有效期。');
      $('#verifyMachine').closest('.input-shell').classList.add('invalid');
      toast('比对的机器码应为 64 位十六进制指纹；也可留空只验证签名与有效期。', 'error');
      return;
    }
    $('#verifyMachine').closest('.input-shell').classList.remove('invalid');
    button.disabled = true;
    const original = button.innerHTML;
    button.innerHTML = `<span class="spinner"></span><span>正在校验…</span>`;
    try {
      const result = await call(api.license.verify({ text, keyId: $('#verifyKey').value, machineId: machineId || undefined }));
      await wait(110);
      showVerification(result);
    } catch (error) {
      toast(`验证失败：${error.message}`, 'error');
    } finally {
      button.disabled = false;
      button.innerHTML = original;
    }
  });

  /* ── License library ────────────────────────────────── */
  let libraryFilter = 'all';
  $('#libraryFilter').addEventListener('click', event => {
    const button = event.target.closest('button[data-filter]');
    if (!button) return;
    libraryFilter = button.dataset.filter;
    $$('#libraryFilter button').forEach(item => item.classList.toggle('active', item === button));
    renderLibrary();
  });
  $('#librarySearch').addEventListener('input', renderLibrary);

  function renderLibrary() {
    const query = $('#librarySearch').value.trim().toLowerCase();
    $('#navCount').textContent = String(state.history.length);
    const filtered = state.history.filter(record => {
      if (libraryFilter === 'valid' && isExpired(record.expires)) return false;
      if (libraryFilter === 'expired' && !isExpired(record.expires)) return false;
      return !query || [record.licenseId, record.type, record.keyLabel, record.keyFingerprint].some(value =>
        String(value || '').toLowerCase().includes(query));
    });
    $('#libraryTotal').textContent = `${filtered.length} 条记录${filtered.length !== state.history.length ? ` · 共 ${state.history.length} 条` : ''}`;
    const list = $('#libraryList');
    if (!filtered.length) {
      const isSearch = Boolean(query) || libraryFilter !== 'all';
      list.innerHTML = `<div class="library-empty"><div class="empty-art">${icon(isSearch ? 'search' : 'seal')}</div>
        <h3>${isSearch ? '没有匹配的许可证' : '许可证库还是空的'}</h3>
        <p>${isSearch ? '试试更换搜索关键词或筛选条件，查看其他已签发的记录。' : '完成第一次签发后，凭证会保存在这里，方便复制、导出或进一步验证。'}</p>
        ${isSearch ? '' : '<button type="button" class="btn primary compact" data-empty-create>' + icon('plus') + '签发第一张许可证</button>'}</div>`;
      $('[data-empty-create]', list)?.addEventListener('click', () => navigate('sign'));
      return;
    }
    list.innerHTML = `<div class="list-head"><span></span><span>授权编号</span><span>版本</span><span>到期日期</span><span>状态</span><span></span></div>` +
      filtered.map(record => {
        const expired = isExpired(record.expires);
        const tone = ['PRO', 'TEAM', 'ENTERPRISE'].includes(record.type) ? record.type.toLowerCase() : 'pro';
        return `<div class="record-row" data-record-id="${escapeHtml(record.id)}">
          <div class="record-icon ${escapeHtml(tone)}">${icon('seal')}</div>
          <div class="record-main"><strong title="${escapeHtml(record.licenseId)}">${escapeHtml(record.licenseId)}</strong><small title="${escapeHtml(record.keyLabel)}">${escapeHtml(record.keyLabel)} · ${record.machineIds.length} 台设备</small></div>
          <div><span class="version-pill ${escapeHtml(tone)}">${escapeHtml(record.type)}</span></div>
          <div class="record-date"><strong>${escapeHtml(record.expires)}</strong><small>签发 ${escapeHtml(record.issued)}</small></div>
          <div><span class="table-status${expired ? ' expired' : ''}">${expired ? '已过期' : '有效'}</span></div>
          <div class="record-actions">
            <button type="button" data-record-action="deploy" aria-label="用 ${escapeHtml(record.licenseId)} 部署到原目录" title="用它部署到原目录">${icon('rocket')}</button>
            <button type="button" data-record-action="copy" aria-label="复制 ${escapeHtml(record.licenseId)} 的许可证" title="复制许可证">${icon('copy')}</button>
            <button type="button" data-record-action="verify" aria-label="验证 ${escapeHtml(record.licenseId)}" title="去验证">${icon('shield')}</button>
            <button type="button" data-record-action="export" aria-label="导出 ${escapeHtml(record.licenseId)}" title="导出授权">${icon('export')}</button>
            <button type="button" class="remove" data-record-action="delete" aria-label="移除 ${escapeHtml(record.licenseId)}" title="移除记录">${icon('trash')}</button>
          </div>
        </div>`;
      }).join('');
  }

  $('#libraryList').addEventListener('click', async event => {
    const button = event.target.closest('button[data-record-action]');
    if (!button) return;
    const id = button.closest('[data-record-id]')?.dataset.recordId;
    const record = state.history.find(item => item.id === id);
    if (!record) return;
    const action = button.dataset.recordAction;
    if (action === 'copy') {
      try {
        await call(api.clipboard.writeText(record.text));
        toast(`已复制 ${record.licenseId}`);
      } catch (error) { toast(`复制失败：${error.message}`, 'error'); }
    } else if (action === 'deploy') {
      await chooseDeployRecord(record.id);
    } else if (action === 'export') {
      exportLicense(record.text);
    } else if (action === 'verify') {
      $('#verifyInput').value = record.text;
      $('#verifyKey').value = record.keyId;
      if (!state.keys.some(key => key.id === record.keyId)) $('#verifyKey').value = state.keys[0]?.id || '';
      $('#verifyMachine').value = record.machineIds[0] || '';
      state.verifyResult = null;
      $('#resultContent').hidden = true;
      $('#resultEmpty').hidden = false;
      navigate('verify');
    } else if (action === 'delete') {
      state.pendingDelete = record.id;
      $('#confirmRecordName').textContent = record.licenseId;
      openDialog($('#confirmDialog'));
    }
  });
  $('#confirmDelete').addEventListener('click', async () => {
    const id = state.pendingDelete;
    if (!id) return;
    try {
      state.history = await call(api.history.delete(id));
      state.pendingDelete = null;
      if (state.deploy?.recordId === id) await refreshDeploySelection();
      closeDialog($('#confirmDialog'));
      renderLibrary();
      toast('记录已从许可证库移除', 'info');
    } catch (error) { toast(`移除失败：${error.message}`, 'error'); }
  });

  /* ── Standalone deployment ───────────────────────────────────────
     Main owns paths, receipts, validation and child processes. This view
     projects snapshots; buttons only request named operations over IPC. */
  function deployNotice(message, tone = '') {
    const node = $('#deployMessage');
    $('span', node).textContent = message;
    node.dataset.tone = tone;
  }

  function deployProgressRows(snapshot) {
    const phase = snapshot?.phase;
    const stage = snapshot?.progress?.stage;
    const ranks = { validating: 0, staging: 1, installing: 2, verifying: 3, complete: 4 };
    const current = phase === 'deploying' ? ranks[stage] ?? 0 : phase === 'ready' ? 4 : phase === 'failed' ? ranks[stage] ?? 0 : -1;
    for (const row of $$('#deployProgress li')) {
      const index = ['source', 'copy', 'patch', 'verify'].indexOf(row.dataset.stage);
      const stateName = current < 0 ? 'waiting' : current === 4 && index <= 3 ? 'done' : index < current ? 'done' : index === current ? (phase === 'failed' ? 'error' : 'active') : 'waiting';
      row.dataset.state = stateName;
      const use = $('.progress-glyph use', row);
      use.setAttribute('href', `#i-${stateName === 'done' ? 'check' : stateName === 'error' ? 'close' : stateName === 'active' ? 'spinner' : ['file', 'copy', 'key', 'shield'][index]}`);
    }
  }

  function renderDeployLaunch(snapshot) {
    const launch = snapshot.launch;
    const node = $('#deployRuntime');
    const phase = launch?.phase || '';
    node.dataset.phase = ['running', 'failed', 'error'].includes(phase) ? phase : 'idle';
    const label = $('#launchDeployLabel');
    const busy = String(state.deployBusy);
    node.setAttribute('aria-busy', busy);
    $('.deploy-runtime-icon use', node).setAttribute('href', `#i-${phase === 'running' ? 'checkcircle' : phase === 'failed' || phase === 'error' ? 'alert' : 'laptop'}`);
    if (phase === 'running') {
      $('#deployRuntimeStatus').textContent = 'Svfic 正在运行';
      $('#deployRuntimeDetail').textContent = `PID ${launch.pid} · 已在原目录进程内换钥，专属配置和状态保存在 .certa`;
      label.textContent = '关闭进程';
      $('#launchDeploy').className = 'btn secondary compact';
    } else if (phase === 'failed' || phase === 'error') {
      $('#deployRuntimeStatus').textContent = phase === 'error' ? '进程未能关闭' : 'Svfic 已退出';
      $('#deployRuntimeDetail').textContent = launch.error?.message || '请检查授权和原目录文件后重试。';
      label.textContent = '再次启动';
      $('#launchDeploy').className = 'btn primary compact';
    } else {
      const ended = ['exited', 'closed'].includes(phase);
      $('#deployRuntimeStatus').textContent = ended ? '上一次启动已结束' : '可直接启动 Svfic';
      $('#deployRuntimeDetail').textContent = ended ? '进程已退出，部署保留。日常运行直接双击原目录的 Svfic.exe 即可。' : '可直接双击原目录的 Svfic.exe，不必经过 svfic，也无需便携启动器。';
      label.textContent = '启动 Svfic';
      $('#launchDeploy').className = 'btn primary compact';
    }
    $('#launchDeploy').disabled = Boolean(state.deployBusy) || !snapshot.receipt;
    $('#openDeployFolder').disabled = Boolean(state.deployBusy) || !snapshot.receipt;
    $('#deployAgain').disabled = Boolean(state.deployBusy) || ['running', 'stopping', 'launching'].includes(phase);
    $('.deploy-success-icon use', $('#deployResult')).setAttribute('href', `#i-${phase === 'running' ? 'play' : 'check'}`);
    $('#deployResultHeading').textContent = phase === 'running' ? 'Svfic 已在原目录运行' : '原目录已部署就绪';
    $('#deployResultKicker').textContent = phase === 'running' ? 'RESIDENT RUNNING' : 'RESIDENT DEPLOYED';
  }

  function renderDeploy() {
    const snapshot = state.deploy;
    if (!snapshot) return;
    const phase = snapshot.phase;
    const busy = ['deploying', 'launching', 'stopping'].includes(phase) || state.deployBusy;
    const complete = phase === 'ready' && Boolean(snapshot.receipt);
    const source = $('#deploySourcePath');
    source.textContent = snapshot.source?.directory || '尚未选择 Svfic 程序目录';
    source.title = snapshot.source?.directory || '';
    const prior = snapshot.source?.installed && snapshot.source?.previous;
    $('#deploySourceState').textContent = snapshot.source ? (prior ? '已接入 · 可更新授权' : '原件已核对') : '待选择';
    $('#deploySourceState').dataset.tone = snapshot.source ? 'ok' : '';
    $('#chooseDeploySource').disabled = busy || complete || snapshot.launch?.phase === 'running';
    $('#deployLicense').disabled = busy || complete || !state.history.length;
    $('#deployNow').disabled = busy || complete || !snapshot.source || !snapshot.recordId;
    $('span', $('#deployNow')).textContent = phase === 'deploying' ? '正在部署到原目录…' : prior ? '更新原目录授权' : '部署到原目录';
    $('#deployNow').setAttribute('aria-busy', String(phase === 'deploying'));
    $('#deployFlow').hidden = complete;
    $('#deployResult').hidden = !complete;
    deployProgressRows(snapshot);
    if (phase === 'deploying') {
      deployNotice(snapshot.progress?.message || '正在准备原目录部署…');
    } else if (phase === 'failed') {
      deployNotice(snapshot.error?.code === 'ROLLBACK_FAILED'
        ? snapshot.error.message
        : (snapshot.error?.message || '部署未完成，请检查设置后重试。') + ' 关闭占用程序后可重试；原程序与原有授权保持可用。', 'error');
    } else if (complete) {
      $('#deployResultPath').textContent = snapshot.receipt.sourceDirectory;
      $('#deployResultLicense').textContent = `${snapshot.receipt.licenseId} · 至 ${snapshot.receipt.licenseExpires}`;
      $('#deployResultFingerprint').textContent = snapshot.receipt.publicKeyFingerprint;
      $('#deployResultDll').textContent = snapshot.receipt.dllSha256;
      renderDeployLaunch(snapshot);
    } else {
      pickDeployNote(snapshot);
      // The receipt is hidden during setup. Do not leave its old busy state
      // on controls that are about to become visible again after a reset.
      $('#launchDeploy').disabled = true;
      $('#openDeployFolder').disabled = true;
      $('#deployAgain').disabled = busy;
    }
  }

  function pickDeployNote(snapshot) {
    const note = $('#deployLicenseNote');
    const record = state.history.find(item => item.id === snapshot.recordId);
    const key = state.keys.find(item => item.id === record?.keyId);
    let message = '选择一份已签发且有效期内的许可证；部署时还会重新验签。';
    let tone = '';
    if (record) {
      if (!key) { message = '找不到这张许可证对应的签发密钥，请重新签发。'; tone = 'warn'; }
      else if (!key.canSign) { message = `「${key.label}」只有公钥，无法复核签名。请改用本机签发密钥签发的凭证。`; tone = 'warn'; }
      else if (key.bits !== 2048) { message = '此密钥为 RSA-' + key.bits + '；原目录适配器仅支持使用 RSA-2048 密钥签发的许可证。'; tone = 'warn'; }
      else if (isExpired(record.expires)) { message = '这张许可证已过期，请到签发页创建有效期内的凭证。'; tone = 'warn'; }
      else { message = `将部署「${key.label}」签发的 ${record.licenseId}。启动时只信任这把公钥，适配器不会改写原件。`; tone = 'ok'; }
    }
    note.dataset.tone = tone;
    $('span', note).textContent = message;
    if (snapshot.error?.message) deployNotice(snapshot.error.message, 'error');
    else deployNotice(snapshot.source ? (snapshot.recordId ? '准备就绪。部署会更新该目录专属的 .certa，不触碰原程序与旧许可证。' : '请选择要部署到原目录的许可证。') : '请先选择未修改的 Svfic v1.52 程序目录。');
  }

  function applyDeploy(next) {
    if (!next || typeof next !== 'object') return;
    state.deploy = next;
    const select = $('#deployLicense');
    const previous = next.recordId || '';
    select.innerHTML = `<option value="">${state.history.length ? '选择许可证…' : '许可证库为空，请先签发'}</option>` + state.history.map(record => {
      const expired = isExpired(record.expires);
      const key = state.keys.find(item => item.id === record.keyId);
      const usable = !expired && key?.canSign && key.bits === 2048;
      return `<option value="${escapeHtml(record.id)}">${escapeHtml(record.licenseId)} · ${escapeHtml(record.type)} · 至 ${escapeHtml(record.expires)}${expired ? ' · 已过期' : ''}${usable ? '' : ' · 不可部署'}</option>`;
    }).join('');
    select.value = state.history.some(record => record.id === previous) ? previous : '';
    pickDeployNote(next);
    renderDeploy();
  }

  async function refreshDeploySelection() {
    if (!api.deploy) return;
    try { applyDeploy(await call(api.deploy.selectLicense(state.deploy?.recordId || null))); }
    catch (error) { renderDeploy(); toast('无法更新部署授权：' + error.message, 'error'); }
  }

  async function chooseDeployRecord(recordId) {
    if (state.deployBusy) return;
    if (recordId && state.history.some(record => record.id === recordId)) {
      state.deployBusy = true;
      try { applyDeploy(await call(api.deploy.selectLicense(recordId))); }
      catch (error) { toast('无法选择部署授权：' + error.message, 'error'); try { applyDeploy(await call(api.deploy.info())); } catch { renderDeploy(); } }
      finally { state.deployBusy = false; renderDeploy(); }
    }
    navigate('deploy');
  }

  $('#previewDeployLink').addEventListener('click', () => {
    if (state.output?.record?.id && state.output.record.id !== state.deploy?.recordId) chooseDeployRecord(state.output.record.id);
    else navigate('deploy');
  });
  $('#deployToSign').addEventListener('click', () => navigate('sign'));
  $('#deployLicense').addEventListener('change', async event => {
    if (state.deployBusy) return;
    state.deployBusy = true;
    renderDeploy();
    try { applyDeploy(await call(api.deploy.selectLicense(event.target.value || null))); }
    catch (error) { toast(error.message, 'error'); try { applyDeploy(await call(api.deploy.info())); } catch { renderDeploy(); } }
    finally { state.deployBusy = false; renderDeploy(); }
  });
  $('#chooseDeploySource').addEventListener('click', async () => {
    if (state.deployBusy) return;
    state.deployBusy = true;
    renderDeploy();
    try {
      const result = await call(api.deploy.chooseSource());
      if (!result.canceled) {
        state.deploy = result.state;
        renderRuntimeCard();
        toast(`已核对 Svfic 原目录：${result.state.source.directory.split(/[\\/]/).pop()}`, 'info');
      }
    } catch (error) { toast('选择原目录失败：' + error.message, 'error'); }
    finally { state.deployBusy = false; renderDeploy(); }
  });
  // Native folder selection owns the path; keep legacy id inert and unfocusable.
  $('#deployNow').addEventListener('click', async () => {
    if (state.deployBusy || !state.deploy || state.deploy.phase === 'deploying' || !state.deploy.source || !state.deploy.recordId) return;
    state.deployBusy = true;
    renderDeploy();
    deployNotice('正在核对原件并部署到 Svfic 原目录…');
    try {
      applyDeploy(await call(api.deploy.start()));
      renderRuntimeCard();
      toast('原目录部署完成，之后可直接启动 Svfic.exe', 'success');
    } catch (error) {
      toast('原目录部署失败：' + error.message, 'error');
      try { applyDeploy(await call(api.deploy.info())); renderRuntimeCard(); } catch { renderDeploy(); }
    } finally { state.deployBusy = false; renderDeploy(); }
  });
  $('#deployAgain').addEventListener('click', async () => {
    if (state.deployBusy || ['running', 'stopping', 'launching'].includes(state.deploy?.launch?.phase)) return;
    state.deployBusy = true;
    renderDeploy();
    try {
      applyDeploy(await call(api.deploy.reset()));
      renderRuntimeCard();
      toast('可更换许可证或程序目录，再次部署', 'info');
    } catch (error) { toast('无法重置部署：' + error.message, 'error'); }
    finally { state.deployBusy = false; renderDeploy(); }
  });
  $('#openDeployFolder').addEventListener('click', async () => {
    if (state.deployBusy) return;
    try { await call(api.deploy.openFolder()); }
    catch (error) { toast('无法打开 Svfic 原目录：' + error.message, 'error'); }
  });
  $('#launchDeploy').addEventListener('click', async () => {
    if (state.deployBusy || !state.deploy?.receipt) return;
    const wasRunning = state.deploy.launch?.phase === 'running';
    state.deployBusy = true;
    renderDeploy();
    try {
      if (wasRunning) {
        applyDeploy(await call(api.deploy.stop()));
        renderRuntimeCard();
        toast('本次启动的 Svfic 已关闭，部署继续保留', 'info');
      } else {
        applyDeploy(await call(api.deploy.launch()));
        renderRuntimeCard();
        toast('Svfic 已从原目录直接启动，专属配置就地保留', 'success');
      }
    } catch (error) {
      toast((wasRunning ? '关闭 Svfic 失败：' : 'Svfic 启动失败：') + error.message, 'error');
      try { applyDeploy(await call(api.deploy.info())); renderRuntimeCard(); } catch { /* keep prior snapshot */ }
    } finally { state.deployBusy = false; renderDeploy(); }
  });
  if (api.deploy) api.deploy.onChanged(snapshot => {
    if (state.page !== 'deploy') { if (state.deploy) state.deploy = snapshot; renderRuntimeCard(); return; }
    try { applyDeploy(snapshot); renderRuntimeCard(); } catch (error) { toast(`无法刷新部署状态：${error.message}`, 'error'); }
  });

  $('#homepageLink').addEventListener('click', async event => {
    event.preventDefault();
    if (state.homepageBusy) return;
    state.homepageBusy = true;
    try {
      await call(api.app.openHomepage());
      toast('已打开 svfic 主页。', 'info');
    } catch (error) {
      toast(`无法打开 svfic 主页：${error.message}`, 'error');
    } finally {
      state.homepageBusy = false;
    }
  });

  /* ── Startup ────────────────────────────────────────── */
  async function initialize() {
    resetForm();
    try {
      const [keyring, history, info, runtime, deploy] = await Promise.all([
        call(api.keys.list()), call(api.history.list()), call(api.app.info()), call(api.runtime.info()), call(api.deploy.info()),
      ]);
      state.history = history;
      state.runtime = runtime;
      state.deploy = deploy;
      applyKeyring(keyring);
      renderRuntimeCard();
      $('#versionText').textContent = `v${info.version}`;
      renderLibrary();
      applyDeploy(deploy);
      window.__certaReady = true;
    } catch (error) {
      $('#signingKeyName').textContent = '初始化失败';
      $('#versionText').textContent = '初始化失败';
      toast(`初始化失败：${error.message}`, 'error');
    }
  }
  initialize();
})();
