'use strict';
// Launch the checked-in source with the bundled runtime. No npm install is needed.
const path = require('node:path');
const { spawn } = require('node:child_process');
const root = path.join(__dirname, '..');
const executable = path.join(root, 'runtime', 'electron', 'electron.exe');
const child = spawn(executable, [root, ...process.argv.slice(2)], {
  stdio: 'inherit', windowsHide: false,
});
child.on('exit', code => { process.exitCode = code ?? 0; });
child.on('error', error => {
  console.error('无法启动 svfic。请先运行 npm run pack，或确认 runtime/electron/electron.exe 存在。', error.message);
  process.exitCode = 1;
});
