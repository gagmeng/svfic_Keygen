'use strict';

/**
 * Build the NSIS installer from dist/win-unpacked. Prefer a prepared makensis
 * through CERTA_NSIS; local development otherwise uses the pinned Temp install
 * or Scoop's "nsis" package. GitHub Actions prepares and pins the compiler.
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { hashFile, walkFiles } = require('./build.js');

const ROOT = path.join(__dirname, '..');
const DIST = path.join(ROOT, 'dist');
const UNPACKED = path.join(DIST, 'win-unpacked');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const SETUP_NAME = `svfic-Setup-${pkg.version}-x64.exe`;
const INSTALL_MARKER = 'svfic-installer-owned-v1';

function parseArgs(argv) {
  const flags = new Set();
  let output = '';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--force') flags.add('force');
    else if (argv[i] === '--output' && argv[i + 1]) output = argv[++i];
    else if (argv[i] === '--meta-only') flags.add('meta-only');
    else throw new Error(`未知构建参数：${argv[i]}`);
  }
  return { force: flags.has('force'), metaOnly: flags.has('meta-only'), output };
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function resolveNsis() {
  const candidates = [
    process.env.CERTA_NSIS,
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'NSIS', 'makensis.exe'),
    process.env['ProgramFiles(x86)'] && path.join(process.env['ProgramFiles(x86)'], 'NSIS', 'makensis.exe'),
    process.env.NSISDIR && path.join(process.env.NSISDIR, 'makensis.exe'),
    process.env.NSISDIR && path.join(process.env.NSISDIR, 'Bin', 'makensis.exe'),
    path.join(os.tmpdir(), `svfic-nsis-${process.env.SVFIC_NSIS_VERSION || '3.13'}`, `nsis-${process.env.SVFIC_NSIS_VERSION || '3.13'}`, 'Bin', 'makensis.exe'),
    path.join(os.homedir(), 'scoop', 'apps', 'nsis', 'current', 'bin', 'makensis.exe'),
  ].filter(Boolean);
  const found = candidates.find(file => fs.existsSync(file) && fs.statSync(file).isFile());
  if (!found) throw new Error('未找到 makensis。请先运行 npm run prepare:nsis（官方 NSIS 3.13，SHA-256 已固定），或设置 CERTA_NSIS。');
  return found;
}

function verifyInstallerRelease(release) {
  const setup = path.join(DIST, SETUP_NAME);
  assert(release.installer && release.installer.file === SETUP_NAME, '发布清单没有对应此版本的安装器。');
  assert(release.installer.mode === 'per-user-nsis' && release.installer.signed === false, '安装器发布元数据不完整。');
  assert(release.hardware && release.hardware.file === 'resources/native/svfic_hardware_reader.exe', '发布清单缺少本机硬件读取器。');
  const reader = path.join(UNPACKED, ...release.hardware.file.split('/'));
  assert(hashFile(reader) === release.hardware.sha256 && fs.statSync(reader).size === release.hardware.bytes,
    '发布目录中的本机硬件读取器与摘要不一致。');
  assert(release.checksums[`win-unpacked/${release.hardware.file}`] === release.hardware.sha256,
    '发布清单未登记本机硬件读取器的 SHA-256。');
  assert(fs.existsSync(setup), '已生成的安装包不存在。');
  assert(hashFile(setup) === release.installer.sha256, '安装包与发布清单摘要不一致。');
  assert(fs.statSync(setup).size === release.installer.bytes, '安装包大小与发布清单不一致。');
  const payloadBytes = walkFiles(UNPACKED).reduce((sum, file) => sum + fs.statSync(path.join(UNPACKED, ...file.split('/'))).size, 0);
  assert(release.installer.requiredPayloadBytes === payloadBytes, '安装器 payload 大小与打包目录不一致。');
  assert(release.checksums[SETUP_NAME] === release.installer.sha256, '安装包校验和缺失或与安装器摘要不一致。');
  return setup;
}

function buildInstaller({ force = false, metaOnly = false, output = '' } = {}) {
  assert(process.platform === 'win32' && process.arch === 'x64', '安装包只能在 Windows x64 上构建。');
  const releaseFile = path.join(DIST, 'release.json');
  assert(fs.existsSync(releaseFile), '请先运行 npm run pack 生成 dist/win-unpacked 与便携版。');
  const release = JSON.parse(fs.readFileSync(releaseFile, 'utf8'));
  assert(release.product === pkg.productName && release.version === pkg.version, '发布清单版本与 package.json 不一致。');
  const exe = path.join(UNPACKED, release.entry);
  assert(fs.existsSync(exe) && hashFile(exe) === release.checksums[`win-unpacked/${release.entry}`], '打包程序缺失或哈希不符。');
  const payloadBytes = () => walkFiles(UNPACKED).reduce((sum, file) => sum + fs.statSync(path.join(UNPACKED, ...file.split('/'))).size, 0);
  if (metaOnly) {
    verifyInstallerRelease(release);
    release.checksums[SETUP_NAME] = release.installer.sha256;
    fs.writeFileSync(releaseFile, JSON.stringify(release, null, 2) + '\n', 'utf8');
    fs.writeFileSync(path.join(DIST, 'SHA256SUMS.txt'), Object.entries(release.checksums).map(([name, value]) => `${value}  ${name}`).join('\n') + '\n', 'utf8');
    console.log(`已写入安装器发布元数据：${SETUP_NAME}（SHA-256 ${release.installer.sha256}）`);
    return { installer: release.installer, log: '' };
  }
  // The installer payload must be exactly the release's unpacked payload; do
  // not accidentally package smoke output, a debugging profile, or a stale zip.
  const payloadFiles = walkFiles(UNPACKED);
  assert(payloadFiles.includes('resources/app.asar') && payloadFiles.includes('svfic.exe'), '安装包 payload 不完整。');
  assert(payloadFiles.includes(release.hardware.file), '安装包 payload 缺少本机硬件读取器。');
  assert(payloadFiles.every(file => !/(^|\/)(?:keyring|history)\.json$|\.pdb$/i.test(file)), '安装包 payload 含非发布文件。');
  for (const key of Object.keys(release.checksums)) {
    if (!key.startsWith('win-unpacked/')) continue;
    const relative = key.slice('win-unpacked/'.length);
    assert(hashFile(path.join(UNPACKED, ...relative.split('/'))) === release.checksums[key], `安装包 payload 哈希不一致：${relative}`);
  }
  const version = pkg.version.replace(/(\.\d+){3}$/, '');
  assert(/^\d+\.\d+\.\d+$/.test(version), 'NSIS 四段式版本资源需要 x.y.z 版本号。');
  const setup = output ? path.resolve(output) : path.join(DIST, SETUP_NAME);
  const candidates = [path.join(DIST, SETUP_NAME), setup];
  assert(force || !candidates.some(file => fs.existsSync(file)), `安装包已存在，拒绝覆盖。确认重建请使用 --force：${setup}`);
  assert(fs.existsSync(path.join(ROOT, 'installer', 'process-check.ps1')), '缺少安装期进程检查脚本。');
  const nsis = resolveNsis();
  const stats = spawnSync(nsis, [
    '/V2', '/INPUTCHARSET', 'UTF8',
    `/DPAYLOAD=${UNPACKED}`,
    `/DINSTALLER_OUTPUT=${setup}`,
    `/DICON_PATH=${path.join(ROOT, 'assets', 'app-icon.ico')}`,
    `/DCHECK_SCRIPT=${path.join(ROOT, 'installer', 'process-check.ps1')}`,
    `/DINSTALL_MARKER=${INSTALL_MARKER}`,
    `/DVERSION=${version}`,
    `/DYEAR=${new Date().getUTCFullYear()}`,
    `/DESTIMATED_SIZE_KB=${Math.round(payloadFiles.reduce((sum, file) => sum + fs.statSync(path.join(UNPACKED, ...file.split('/'))).size, 0) / 1024)}`,
    path.join(ROOT, 'installer', 'svfic.nsi'),
  ], { cwd: DIST, encoding: 'utf8', windowsHide: true, maxBuffer: 32 * 1024 * 1024 });
  if (stats.error) throw new Error(`无法启动 makensis：${stats.error.message}`);
  const log = `${stats.stdout || ''}\n${stats.stderr || ''}`;
  if (stats.status !== 0 || !fs.existsSync(setup)) throw new Error(`NSIS 编译失败（exit ${stats.status}）：\n${log.slice(-5000)}`);
  assert(log.trim().split(/\r?\n/).filter(line => /^\d+ warning:|^\d+ warnings:/.test(line.trim())).length === 0, `NSIS 产生警告：\n${log.slice(-5000)}`);
  const digest = hashFile(setup);
  const installer = { file: SETUP_NAME, bytes: fs.statSync(setup).size, sha256: digest, signed: false, mode: 'per-user-nsis', requiredPayloadBytes: payloadBytes() };
  for (const candidate of candidates) {
    if (path.resolve(candidate) !== path.resolve(setup) && fs.existsSync(candidate)) fs.rmSync(candidate);
  }
  release.installer = installer;
  release.checksums[SETUP_NAME] = digest;
  fs.writeFileSync(releaseFile, JSON.stringify(release, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(DIST, 'SHA256SUMS.txt'), Object.entries(release.checksums).map(([name, value]) => `${value}  ${name}`).join('\n') + '\n', 'utf8');
  console.log(`已生成 dist/${SETUP_NAME}（${(installer.bytes / 1048576).toFixed(1)} MiB，SHA-256 ${digest}）`);
  return { installer, nsis, log };
}

module.exports = { SETUP_NAME, INSTALL_MARKER, resolveNsis, verifyInstallerRelease, buildInstaller };

if (require.main === module) {
  try { buildInstaller(parseArgs(process.argv.slice(2))); } catch (error) { console.error(`安装包构建失败：${error.message}`); process.exitCode = 1; }
}
