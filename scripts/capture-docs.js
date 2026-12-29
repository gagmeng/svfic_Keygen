'use strict';

/*
 * Regenerate the README photographs against the application with a synthetic
 * hardware fixture. The production application is not modified.
 * Run: node scripts/capture-docs.js
 *
 * The fixture replaces only readLocalHardware() in the launched main process.
 * All keys, licenses, the preview profile and deployment live in disposable
 * locations. This script never queries the host's hardware identifiers,
 * updates the supplied Svfic directory, opens the real application profile,
 * or starts a target process.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { _electron: electron } = require('playwright-core');

const ROOT = path.join(__dirname, '..');
const DEMO_ROOT = path.join(process.env.PUBLIC || 'C:\\Users\\Public', 'Svfic-README-1.0.0-demo');
const ORIGINAL = process.env.SVFIC_ORIGINAL || path.join(ROOT, '..', 'svficV1.52');
const ELECTRON_RUNTIME = path.join(ROOT, 'runtime', 'electron', 'electron.exe');
const OUT = path.join(ROOT, 'docs', 'screenshots');
const FIXTURE = path.join(DEMO_ROOT, 'Svfic');
// Documentation-only fingerprints; neither is read from a real device.
const DEVICE_1 = 'dd8183ef1dc33bea23a2bd282dfcceb109785761f3ef92a5c0681ba356be7635';
const DEVICE_2 = '585477cfbf2590718504c3e632254c4bbad2a713ea2888434ceef8466ce1ad8f';
const LICENSE_ID = 'SVFIC-README-DEMO';
const OWN_PREFIX = 'certa-readme-';

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(check, label, timeout = 15000) {
  const deadline = Date.now() + timeout;
  let last;
  while (Date.now() < deadline) {
    try {
      if (last = await check()) return last;
    } catch (error) { last = error; }
    await pause(60);
  }
  throw new Error(`Timed out: ${label}. Last result: ${last?.message || last}`);
}

function snapshot(dir) {
  const out = {};
  function visit(rel) {
    for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const child = path.join(rel, entry.name);
      if (entry.isDirectory()) visit(child);
      else if (entry.isFile()) out[child] = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, child))).digest('hex');
    }
  }
  visit('');
  return out;
}

async function run() {
  assert.equal(fs.statSync(ELECTRON_RUNTIME).isFile(), true, 'The source Electron runtime is required');
  assert.equal(fs.statSync(path.join(ORIGINAL, 'Svfic.exe')).isFile(), true, 'Unmodified Svfic v1.52 sample is required');
  assert.equal(fs.existsSync(DEMO_ROOT), false, `Refusing to reuse existing demo directory: ${DEMO_ROOT}`);
  fs.mkdirSync(OUT, { recursive: true });
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), OWN_PREFIX));
  const harness = fs.mkdtempSync(path.join(os.tmpdir(), OWN_PREFIX + 'entry-'));
  const packageInfo = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  fs.writeFileSync(path.join(harness, 'package.json'), JSON.stringify({
    name: packageInfo.name, productName: packageInfo.productName,
    version: packageInfo.version, main: 'bootstrap.cjs',
  }, null, 2));
  fs.writeFileSync(path.join(harness, 'bootstrap.cjs'), [
    "'use strict';",
    `const machine = require(${JSON.stringify(path.join(ROOT, 'src', 'core', 'machine'))});`,
    `machine.readLocalHardware = async () => ({ machineId: ${JSON.stringify(DEVICE_1)} });`,
    `require(${JSON.stringify(path.join(ROOT, 'src', 'main.js'))});`,
    '',
  ].join('\n'));
  const originalBefore = snapshot(ORIGINAL);
  fs.mkdirSync(DEMO_ROOT, { recursive: true });
  await fsp.cp(ORIGINAL, FIXTURE, {
    recursive: true, errorOnExist: true, force: false,
    filter: source => {
      const rel = path.relative(ORIGINAL, source);
      return rel === '' || !/^(?:\.certa(?:\\|$)|version\.dll$|\.certa-resident-)/i.test(rel);
    },
  });
  const sourceBefore = snapshot(FIXTURE);
  assert.equal(Object.keys(sourceBefore).length > 0, true, 'Preview fixture contains the original files');
  const env = { ...process.env, CERTA_USER_DATA: profile, CERTA_SVFIC_APPDATA: path.join(profile, 'roaming') };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.NODE_OPTIONS;
  let app, page;
  let deployed = false;
  try {
    app = await electron.launch({ executablePath: ELECTRON_RUNTIME, args: [harness], cwd: ROOT, env });
    page = await app.firstWindow();
    page.setDefaultTimeout(18000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.waitForFunction(() => window.__certaReady === true);
    await app.evaluate(({ BrowserWindow }) => {
      const win = BrowserWindow.getAllWindows()[0];
      win.unmaximize();
      win.setSize(1380, 880);
    });
    await pause(350);

    const text = async selector => (await page.locator(selector).innerText()).trim();
    const waitText = (selector, expected) => until(async () => {
      const actual = await text(selector);
      return (expected instanceof RegExp ? expected.test(actual) : actual === expected) ? actual : false;
    }, `${selector} = ${expected}`);
    const raw = call => page.evaluate(async name => {
      const [namespace, method] = name.split('.');
      const result = await window.certa[namespace][method]();
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.data;
    }, call);
    assert.equal((await raw('machine.local')).machineId, DEVICE_1, 'only the synthetic hardware fixture is visible to the application');
    const shot = async name => {
      await until(async () => (await page.locator('.toast').count()) === 0, 'waiting for toasts to naturally dismiss', 7000);
      await page.screenshot({ path: path.join(OUT, name + '.png'), animations: 'disabled', timeout: 45000 });
      console.log(`captured docs/screenshots/${name}.png`);
    };

    // 1. Create a throwaway demo signer with the visible creation workflow.
    await page.locator('.nav-item[data-page="keys"]').click();
    await page.locator('#openGenerate').click();
    await page.locator('#newKeyLabel').fill('使用说明演示密钥');
    await page.locator('#createKeySubmit').click();
    await until(() => page.locator('#createDialog').evaluate(node => !node.open), 'demo key created');
    await waitText('#signingKeyName', /使用说明演示密钥 · 2048 位/);
    const keyId = (await raw('keys.list')).activeKeyId;
    assert.ok(keyId);
    await page.locator(`#keyList [data-key-id="${keyId}"]`).click();
    await waitText('#keyDetailName', '使用说明演示密钥');
    await shot('guide-keys');

    // 2. Sign a real TEAM license bound to two explicitly synthetic devices.
    await page.locator('.nav-item[data-page="sign"]').click();
    await page.locator('#typeSegment button[data-type="TEAM"]').click();
    await page.locator('#dualToggle').click();
    await page.locator('#licenseId').fill(LICENSE_ID);
    await page.locator('#issued').fill('2026-12-29');
    await page.locator('#issued').dispatchEvent('change');
    await page.locator('#expires').fill('2027-12-29');
    await page.locator('#expires').dispatchEvent('change');
    await page.locator('#machine1').fill(DEVICE_1);
    await page.locator('#machine2').fill(DEVICE_2);
    await page.locator('#signButton').click();
    await waitText('#previewStatus', '已签发');
    const signed = (await raw('history.list')).find(item => item.licenseId === LICENSE_ID);
    assert.ok(signed?.text);
    const licenseText = signed.text;
    await shot('guide-sign');

    // 3. Paste that exact text into the ordinary verification workspace.
    await page.locator('.nav-item[data-page="verify"]').click();
    await page.locator('#verifyKey').selectOption(keyId);
    await page.locator('#verifyInput').fill(licenseText);
    await page.locator('#verifyMachine').fill(DEVICE_1);
    await page.locator('#verifyButton').click();
    await waitText('#resultTitle', '验证通过');
    await waitText('#resultCode', 'VERIFICATION · CODE 0');
    await until(() => page.locator('#verifyButton').isEnabled(), 'verification finished');
    assert.deepEqual((await page.locator('.check-row .check-state').allInnerTexts()).map(x => x.trim()), ['通过', '通过', '通过', '通过']);
    await shot('guide-verify');

    await page.locator('#verifyMachine').fill('f'.repeat(64));
    await page.locator('#verifyButton').click();
    await waitText('#resultTitle', /未通过|设备|不匹配|失败/);
    await until(() => page.locator('#verifyButton').isEnabled(), 'mismatch verification finished');
    assert.equal((await text('#resultCode')).includes('CODE 3'), true);
    await shot('guide-machine-mismatch');

    // 4. The library shows the actual persisted record.
    await page.locator('.nav-item[data-page="library"]').click();
    await until(async () => (await page.locator('#libraryList .record-row').count()) === 1, 'one demo record visible');
    assert.match(await text('#libraryList'), /SVFIC-README-DEMO/);
    await shot('guide-library');

    // 5. Replace only the native directory picker with the disposable preview path.
    await page.locator('.nav-item[data-page="deploy"]').click();
    await waitText('#deploySourceState', '待选择');
    await app.evaluate(({ dialog }, fixture) => {
      dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [fixture] });
    }, FIXTURE);
    await page.locator('#chooseDeploySource').click();
    await until(async () => path.resolve(await text('#deploySourcePath')).toLowerCase() === path.resolve(FIXTURE).toLowerCase(), 'preview directory selected');
    await waitText('#deploySourceState', '原件已核对');
    await until(() => page.locator('#deployLicense option[value="' + signed.id + '"]').count(), 'demo record selectable');
    await page.locator('#deployLicense').selectOption(signed.id);
    await waitText('#deployNow', '部署到原目录');
    await until(() => page.locator('#deployNow').isEnabled(), 'deployment ready to invoke');
    assert.equal(await page.locator('#deployResult').isVisible(), false);
    await shot('guide-deploy-setup');

    await page.locator('#deployNow').click();
    deployed = true;
    await waitText('#deployResultHeading', '原目录已部署就绪');
    await waitText('#deployResultKicker', 'RESIDENT DEPLOYED');
    await until(() => page.locator('#deployResult').isVisible(), 'successful receipt visible');
    assert.match(await text('#deployResultLicense'), /SVFIC-README-DEMO/);
    const info = (await raw('deploy.info')).receipt;
    assert.equal(info.licenseId, LICENSE_ID);
    assert.equal(info.verified, true);
    assert.equal(info.sourceDirectory.toLowerCase(), path.resolve(FIXTURE).toLowerCase());
    assert.equal(fs.readFileSync(path.join(FIXTURE, '.certa', 'Roaming', 'svfic', 'license.json'), 'utf8'), licenseText);
    assert.equal(JSON.parse(fs.readFileSync(path.join(FIXTURE, '.certa', 'install.json'), 'utf8')).installId, info.installId);
    assert.equal(fs.existsSync(path.join(FIXTURE, 'version.dll')), true);
    await shot('guide-deploy');

    // No launch button is pressed: receipt capture does not start Svfic.
    assert.deepEqual(errors, [], 'no renderer exceptions');
    const sourceAfter = snapshot(FIXTURE);
    for (const [name, digest] of Object.entries(sourceBefore)) assert.equal(sourceAfter[name], digest, `original file unchanged: ${name}`);
    for (const name of Object.keys(sourceAfter).filter(name => !(name in sourceBefore))) {
      assert.match(name, /^(?:version\.dll|\.certa\\)/i, 'only adapter and private state added');
    }
    console.log(`verified original files unchanged (${Object.keys(sourceBefore).length} files); added ${Object.keys(sourceAfter).length - Object.keys(sourceBefore).length} files`);
  } finally {
    if (app) {
      try { await app.close(); } catch { /* the app may already have closed after an error */ }
    }
    if (fs.existsSync(DEMO_ROOT)) await fsp.rm(DEMO_ROOT, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    await fsp.rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    await fsp.rm(harness, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    assert.deepEqual(snapshot(ORIGINAL), originalBefore, 'supplied original directory stayed byte-for-byte unchanged');
    console.log('removed the isolated demo profile and disposable fixture');
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
