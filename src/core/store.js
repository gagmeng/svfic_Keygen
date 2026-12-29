'use strict';

const fs = require('node:fs');
const path = require('node:path');

class Store {
  constructor(directory) {
    this.directory = directory;
    this.keyringPath = path.join(directory, 'keyring.json');
    this.historyPath = path.join(directory, 'history.json');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  }

  readJson(filePath, fallback) {
    let raw;
    try {
      raw = fs.readFileSync(filePath, 'utf8');
    } catch (error) {
      if (error && error.code === 'ENOENT') return fallback;
      throw error;
    }
    return JSON.parse(raw);
  }

  writeJson(filePath, value, mode = 0o600) {
    const temporary = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(value, null, 2) + '\n', { encoding: 'utf8', mode });
    try {
      fs.renameSync(temporary, filePath);
    } catch (error) {
      // Windows can reject a replace while another process briefly holds the target.
      try {
        fs.rmSync(filePath, { force: true });
        fs.renameSync(temporary, filePath);
      } catch {
        fs.rmSync(temporary, { force: true });
        throw error;
      }
    }
    try {
      fs.chmodSync(filePath, mode);
    } catch {
      // chmod is best-effort on Windows; the data directory still stays in the user's profile.
    }
  }

  loadKeyring() {
    return this.readJson(this.keyringPath, null);
  }

  saveKeyring(keyring) {
    this.writeJson(this.keyringPath, keyring, 0o600);
  }

  loadHistory() {
    const value = this.readJson(this.historyPath, { version: 1, records: [] });
    return Array.isArray(value?.records) ? value.records : [];
  }

  saveHistory(records) {
    this.writeJson(this.historyPath, { version: 1, records }, 0o600);
  }
}

module.exports = { Store };
