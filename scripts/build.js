'use strict';

/**
 * Offline Windows x64 build for svfic.
 *
 * Inputs are already present in this workspace: the official Electron runtime,
 * global `asar`, a cached `rcedit-x64.exe`, and Python 3 for the portable ZIP.
 * Nothing is installed or downloaded by this script. Only the application files
 * in APP_FILES enter app.asar; test profiles and developer probes never do.
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const DIST = path.join(ROOT, 'dist');
const UNPACKED = path.join(DIST, 'win-unpacked');
const ZIP_NAME = `svfic-Portable-${pkg.version}-x64.zip`;
const EXE_NAME = `${pkg.productName}.exe`;
const APP_FILES = ['package.json', 'src'];
const NATIVE_HELPER = 'svfic_memory_runtime.exe';
const HARDWARE_READER = 'svfic_hardware_reader.exe';
const RESIDENT_ADAPTER = 'svfic_resident_adapter.dll';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function hashBuffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function hashFile(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const block = Buffer.allocUnsafe(1024 * 1024);
  try {
    let count;
    while ((count = fs.readSync(fd, block, 0, block.length, null)) > 0) {
      hash.update(block.subarray(0, count));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function walkFiles(directory, prefix = '') {
  const files = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name, 'en'))) {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...walkFiles(full, relative));
    else if (entry.isFile()) files.push(relative);
    else throw new Error(`应用归档不接受链接或特殊文件：${relative}`);
  }
  return files;
}

function run(executable, args, options = {}) {
  const result = spawnSync(executable, args, {
    cwd: ROOT, encoding: 'utf8', windowsHide: true,
    maxBuffer: 32 * 1024 * 1024, ...options,
  });
  if (result.error) throw new Error(`无法启动 ${executable}：${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${path.basename(executable)} 失败（exit ${result.status}）：${(result.stderr || result.stdout || '').trim().slice(-1800)}`);
  }
  return result.stdout;
}

function sleepSync(milliseconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

function runResourceEdit(executable, args) {
  // rcedit replaces the PE resource section via a temporary executable. Right
  // after copying the 200 MB Electron binary, Windows can still hold a scan or
  // indexer handle briefly; its otherwise-transient error is "Unable to commit
  // changes". Repeating the same idempotent edit settles that lock.
  let last = '';
  for (let attempt = 1; attempt <= 10; attempt++) {
    const result = spawnSync(executable, args, {
      cwd: ROOT, encoding: 'utf8', windowsHide: true, maxBuffer: 4 * 1024 * 1024,
    });
    if (result.error) throw new Error(`无法启动 rcedit：${result.error.message}`);
    if (result.status === 0) return;
    last = String(result.stderr || result.stdout || '').trim();
    if (!/Unable to commit changes/i.test(last) || attempt === 10) {
      throw new Error(`rcedit 失败（exit ${result.status}）：${last.slice(-1800)}`);
    }
    sleepSync(700);
  }
}

function resolveAsar() {
  const candidates = [
    process.env.CERTA_ASAR,
    process.env.APPDATA && path.join(process.env.APPDATA, 'npm', 'node_modules', 'asar'),
    '@electron/asar',
    'asar',
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      const api = require(candidate);
      if (api && typeof api.createPackageWithOptions === 'function' && typeof api.extractFile === 'function') {
        return { api, location: candidate };
      }
    } catch { /* try the next installed location */ }
  }
  throw new Error('未找到 asar。请安装全局 asar@3.2.0，或通过 CERTA_ASAR 指定其模块目录。');
}

function resolveRcedit() {
  const candidates = [process.env.CERTA_RCEDIT].filter(Boolean);
  const cache = process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'electron-builder', 'Cache', 'winCodeSign');
  if (cache && fs.existsSync(cache)) {
    for (const entry of fs.readdirSync(cache).sort()) {
      candidates.push(path.join(cache, entry, 'rcedit-x64.exe'));
    }
  }
  candidates.push(path.join(ROOT, 'node_modules', 'rcedit', 'bin', 'rcedit-x64.exe'));
  const found = candidates.find(candidate => candidate && fs.existsSync(candidate) && fs.statSync(candidate).isFile());
  if (!found) throw new Error('未找到 rcedit-x64.exe。请通过 CERTA_RCEDIT 指定它。');
  return found;
}

function resolvePython() {
  const candidates = [process.env.CERTA_PYTHON || 'python'];
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ['--version'], { encoding: 'utf8', windowsHide: true });
    if (!probe.error && probe.status === 0) return candidate;
  }
  throw new Error('生成便携 ZIP 需要 Python 3；可通过 CERTA_PYTHON 指定解释器。');
}

function makeZip(python, source, destination) {
  const code = [
    'import os, shutil, sys, zipfile',
    'src, dst, root = sys.argv[1:4]',
    'with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:',
    '    for directory, dirs, files in os.walk(src):',
    '        dirs.sort()',
    '        for name in sorted(files):',
    '            full = os.path.join(directory, name)',
    '            relative = os.path.relpath(full, src).replace(os.sep, "/")',
    '            info = zipfile.ZipInfo.from_file(full, root + "/" + relative)',
    '            info.external_attr = 0o100644 << 16',
    '            with open(full, "rb") as incoming, archive.open(info, "w") as outgoing:',
    '                shutil.copyfileobj(incoming, outgoing, 1024 * 1024)',
  ].join('\n');
  run(python, ['-X', 'utf8', '-c', code, source, destination, pkg.productName]);
}

function addResourceMetadata(rcedit, executable) {
  const numbers = pkg.version.split('.').map(Number);
  while (numbers.length < 4) numbers.push(0);
  assert(numbers.length === 4 && numbers.every(Number.isInteger), '版本号必须为 x.y.z 形式');
  const version = numbers.join('.');
  const metadata = {
    CompanyName: pkg.author || 'svfic',
    FileDescription: 'svfic · 授权工作台',
    InternalName: pkg.productName,
    LegalCopyright: `Copyright © ${new Date().getUTCFullYear()} svfic`,
    OriginalFilename: EXE_NAME,
    ProductName: pkg.productName,
    FileVersion: version,
    ProductVersion: version,
  };
  const args = [executable, '--set-icon', path.join(ROOT, 'assets', 'app-icon.ico')];
  for (const [key, value] of Object.entries(metadata)) {
    if (key === 'FileVersion') args.push('--set-file-version', value);
    else if (key === 'ProductVersion') args.push('--set-product-version', value);
    else args.push('--set-version-string', key, value);
  }
  runResourceEdit(rcedit, args);
}

function readArchiveIndex(archive) {
  // Read the Electron ASAR header directly: descend directory nodes only and
  // preserve offsets so callers can check bytes against the actual package.
  const fd = fs.openSync(archive, 'r');
  let headerJson;
  let headerSize;
  try {
    const prefix = Buffer.alloc(16);
    const read = fs.readSync(fd, prefix, 0, prefix.length, 0);
    assert(read === 16, `无法读取 asar 头部：${archive}`);
    assert(prefix.readUInt32LE(0) === 4, 'asar 尺寸 pickle 头无效');
    headerSize = prefix.readUInt32LE(4);
    assert(headerSize > 16 && headerSize < 16 * 1024 * 1024, 'asar 头部大小超出合理范围');
    const header = Buffer.alloc(headerSize);
    assert(fs.readSync(fd, header, 0, headerSize, 8) === headerSize, '无法读取完整 asar 头部');
    assert(header.readUInt32LE(0) === headerSize - 4, 'asar 头部 pickle 长度不符');
    const stringLength = header.readUInt32LE(4);
    assert(stringLength + 8 <= headerSize && stringLength + 8 >= headerSize - 4, 'asar JSON 字符串长度不符');
    headerJson = JSON.parse(header.subarray(8, 8 + stringLength).toString('utf8'));
  } finally {
    fs.closeSync(fd);
  }
  assert(headerJson && typeof headerJson.files === 'object' && headerJson.files !== null, '无效的 asar 根目录');
  const entries = [];
  function visit(node, prefix = '') {
    assert(node && typeof node.files === 'object' && node.files !== null, `无效的 asar 目录：${prefix || '/'}`);
    for (const [name, child] of Object.entries(node.files)) {
      assert(name && name !== '.' && name !== '..' && !/[\\/]/.test(name), `档案路径名无效：${name}`);
      const relative = prefix ? `${prefix}/${name}` : name;
      if (child.files) {
        assert(!child.link && !child.unpacked, `不支持目录链接或解包目录：${relative}`);
        visit(child, relative);
      } else {
        assert(/^\d+$/.test(child.offset || ''), `文件缺少有效偏移：${relative}`);
        assert(Number.isSafeInteger(child.size) && child.size >= 0, `文件缺少有效长度：${relative}`);
        assert(!child.link && !child.unpacked, `不接受链接或归档外文件：${relative}`);
        entries.push({ path: relative, size: child.size, offset: Number(child.offset) });
      }
    }
  }
  visit(headerJson);
  entries.sort((a, b) => a.offset - b.offset);
  let nextOffset = 0;
  for (const entry of entries) {
    assert(entry.offset === nextOffset, `asar 数据偏移不连续：${entry.path}`);
    nextOffset += entry.size;
  }
  assert(8 + headerSize + nextOffset === fs.statSync(archive).size, 'asar 数据区长度与头信息不符');
  return { headerSize, entries: entries.sort((a, b) => a.path.localeCompare(b.path, 'en')) };
}

function readPackedFile(archive, headerSize, entry) {
  const result = Buffer.alloc(entry.size);
  const fd = fs.openSync(archive, 'r');
  try {
    assert(fs.readSync(fd, result, 0, entry.size, 8 + headerSize + entry.offset) === entry.size, `无法读取归档文件：${entry.path}`);
  } finally {
    fs.closeSync(fd);
  }
  return result;
}

function listRegularFiles(asar, archive) {
  void asar;
  return readArchiveIndex(archive).entries.map(entry => entry.path);
}

async function build() {
  assert(process.platform === 'win32' && process.arch === 'x64', '此构建脚本用于 Windows x64。');
  assert(pkg.productName === 'svfic' && pkg.main === 'src/main.js', 'package.json 的产品入口与构建约定不符。');
  assert(path.resolve(DIST) === path.join(ROOT, 'dist'), '构建输出目录校验失败。');
  const runtime = path.join(ROOT, 'runtime', 'electron');
  assert(fs.existsSync(path.join(runtime, 'electron.exe')), '缺少 runtime/electron/electron.exe。');
  assert(fs.existsSync(path.join(ROOT, 'assets', 'app-icon.ico')), '缺少应用图标 assets/app-icon.ico。');
  const helperSource = path.join(ROOT, 'assets', 'native', NATIVE_HELPER);
  assert(fs.existsSync(helperSource) && fs.statSync(helperSource).isFile(), `缺少原生运行时加载器 assets/native/${NATIVE_HELPER}。`);
  const hardwareSource = path.join(ROOT, 'assets', 'native', HARDWARE_READER);
  assert(fs.existsSync(hardwareSource) && fs.statSync(hardwareSource).isFile(), `缺少原生硬件读取器 assets/native/${HARDWARE_READER}。`);
  const adapterSource = path.join(ROOT, 'assets', 'native', RESIDENT_ADAPTER);
  assert(fs.existsSync(adapterSource) && fs.statSync(adapterSource).isFile(), `缺少原目录适配器 assets/native/${RESIDENT_ADAPTER}。`);
  const resident = require('../src/resident.js');
  assert(resident.ADAPTER_SHA256 === hashFile(adapterSource), '原目录适配器与安装模块登记的 SHA-256 不一致。');
  const electronVersion = fs.readFileSync(path.join(runtime, 'version'), 'utf8').trim();
  const { api: asar, location: asarLocation } = resolveAsar();
  const rcedit = resolveRcedit();
  const python = resolvePython();
  const staging = path.join(ROOT, `.certa-build-${process.pid}-${crypto.randomBytes(3).toString('hex')}`);
  const stageOut = UNPACKED;
  const rawApp = path.join(staging, 'app');
  fs.mkdirSync(staging, { recursive: true });
  try {
    // Assemble directly at the final path. On Windows, renaming a directory
    // containing a freshly resource-edited Electron binary can fail with
    // EPERM long after release while a scanner still holds the executable.
    fs.rmSync(DIST, { recursive: true, force: true });
    fs.mkdirSync(stageOut, { recursive: true });
    console.log(`[1/6] 复制 Electron ${electronVersion} 运行时…`);
    fs.cpSync(runtime, stageOut, { recursive: true });
    const executable = path.join(stageOut, EXE_NAME);
    fs.renameSync(path.join(stageOut, 'electron.exe'), executable);
    for (const leftover of ['resources/default_app.asar', 'resources/app']) {
      fs.rmSync(path.join(stageOut, leftover), { recursive: true, force: true });
    }
    // The helper is a native process executable, not an app.asar resource.
    // It lives under resources/native next to the unchanged Electron runtime.
    const nativeDirectory = path.join(stageOut, 'resources', 'native');
    fs.mkdirSync(nativeDirectory, { recursive: true });
    fs.copyFileSync(helperSource, path.join(nativeDirectory, NATIVE_HELPER));
    fs.copyFileSync(hardwareSource, path.join(nativeDirectory, HARDWARE_READER));

    console.log('[2/6] 写入 Windows 图标、产品名称与版本资源…');
    addResourceMetadata(rcedit, executable);

    console.log('[3/6] 以白名单打包 app.asar…');
    fs.mkdirSync(path.join(rawApp, 'assets'), { recursive: true });
    for (const entry of APP_FILES) {
      fs.cpSync(path.join(ROOT, entry), path.join(rawApp, entry), { recursive: true });
    }
    fs.copyFileSync(path.join(ROOT, 'assets', 'app-icon.png'), path.join(rawApp, 'assets', 'app-icon.png'));
    fs.mkdirSync(path.join(rawApp, 'assets', 'native'), { recursive: true });
    fs.copyFileSync(adapterSource, path.join(rawApp, 'assets', 'native', RESIDENT_ADAPTER));
    const expectedFiles = walkFiles(rawApp);
    const archive = path.join(stageOut, 'resources', 'app.asar');
    await asar.createPackageWithOptions(rawApp, archive, { dot: false });
    const archiveIndex = readArchiveIndex(archive);
    const archiveEntries = archiveIndex.entries.map(entry => entry.path);
    assert(JSON.stringify(archiveEntries.slice().sort()) === JSON.stringify(expectedFiles.slice().sort()),
      `app.asar 文件清单与白名单不一致：${archiveEntries.join(', ')}`);
    assert(archiveIndex.headerSize === asar.getRawHeader(archive).headerSize, '独立 asar 头解析与打包库不一致');
    const packedByPath = new Map(archiveIndex.entries.map(entry => [entry.path, entry]));
    const archivedFiles = expectedFiles.map(relative => {
      const original = hashBuffer(fs.readFileSync(path.join(rawApp, ...relative.split('/'))));
      const packed = hashBuffer(readPackedFile(archive, archiveIndex.headerSize, packedByPath.get(relative)));
      assert(original === packed, `归档内容校验失败：${relative}`);
      return { path: relative, bytes: fs.statSync(path.join(rawApp, ...relative.split('/'))).size, sha256: packed };
    });
    fs.rmSync(rawApp, { recursive: true, force: true });

    console.log('[4/6] 发布目录就绪：dist/win-unpacked…');

    console.log('[5/6] 压缩便携 ZIP…');
    const zipPath = path.join(DIST, ZIP_NAME);
    makeZip(python, UNPACKED, zipPath);

    console.log('[6/6] 计算 SHA-256 并写入发布清单…');
    const hash = {
      exe: hashFile(path.join(UNPACKED, EXE_NAME)),
      asar: hashFile(path.join(UNPACKED, 'resources', 'app.asar')),
      zip: hashFile(zipPath),
    };
    const manifest = {
      schemaVersion: 1,
      product: pkg.productName,
      version: pkg.version,
      builtAt: new Date().toISOString(),
      platform: 'win32-x64',
      electron: electronVersion,
      entry: EXE_NAME,
      signed: false,
      archive: {
        file: 'resources/app.asar', bytes: fs.statSync(path.join(UNPACKED, 'resources', 'app.asar')).size,
        sha256: hash.asar, files: archivedFiles,
      },
      portable: { file: ZIP_NAME, root: 'svfic/', bytes: fs.statSync(zipPath).size, sha256: hash.zip },
      native: {
        file: `resources/native/${NATIVE_HELPER}`, bytes: fs.statSync(path.join(nativeDirectory, NATIVE_HELPER)).size,
        sha256: hashFile(path.join(nativeDirectory, NATIVE_HELPER)),
      },
      hardware: {
        file: `resources/native/${HARDWARE_READER}`, bytes: fs.statSync(path.join(nativeDirectory, HARDWARE_READER)).size,
        sha256: hashFile(path.join(nativeDirectory, HARDWARE_READER)),
      },
      deploy: {
        mode: 'resident-in-place', adapterApi: resident.ADAPTER_API,
        adapterTemplate: `assets/native/${RESIDENT_ADAPTER}`,
        sha256: hashFile(adapterSource),
        target: { version: '1.52', exeSha256: resident.SOURCE_EXE_SHA256, dllSha256: resident.SOURCE_DLL_SHA256 },
      },
      checksums: {
        [`win-unpacked/${EXE_NAME}`]: hash.exe,
        'win-unpacked/resources/app.asar': hash.asar,
        [`win-unpacked/resources/native/${NATIVE_HELPER}`]: hashFile(path.join(nativeDirectory, NATIVE_HELPER)),
        [`win-unpacked/resources/native/${HARDWARE_READER}`]: hashFile(path.join(nativeDirectory, HARDWARE_READER)),
        [ZIP_NAME]: hash.zip,
      },
    };
    fs.writeFileSync(path.join(DIST, 'release.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    fs.writeFileSync(path.join(DIST, 'SHA256SUMS.txt'), Object.entries(manifest.checksums)
      .map(([name, digest]) => `${digest}  ${name}`).join('\n') + '\n', 'utf8');
    console.log(`已生成 dist/win-unpacked/${EXE_NAME}（${(fs.statSync(path.join(UNPACKED, EXE_NAME)).size / 1048576).toFixed(1)} MiB）`);
    console.log(`已生成 dist/${ZIP_NAME}（${(manifest.portable.bytes / 1048576).toFixed(1)} MiB）`);
    console.log(`app.asar: ${archivedFiles.length} 个文件；构建工具 asar=${asarLocation}`);
  } catch (error) {
    // Never leave a half-written release that someone might launch by mistake.
    fs.rmSync(DIST, { recursive: true, force: true });
    throw error;
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

module.exports = { hashBuffer, hashFile, resolveAsar, walkFiles, listRegularFiles, readArchiveIndex, readPackedFile };

if (require.main === module) {
  build().catch(error => {
    console.error(`构建失败：${error.message}`);
    process.exitCode = 1;
  });
}
