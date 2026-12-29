'use strict';

const { contextBridge, ipcRenderer } = require('electron');

/**
 * The renderer gets only explicit, narrow capabilities. Private keys never
 * cross this bridge: signing and private-key backup happen in the main process.
 */
contextBridge.exposeInMainWorld('certa', Object.freeze({
  window: Object.freeze({
    minimize: () => ipcRenderer.send('window:minimize'),
    toggleMaximize: () => ipcRenderer.send('window:toggle-maximize'),
    close: () => ipcRenderer.send('window:close'),
  }),
  app: Object.freeze({
    info: () => ipcRenderer.invoke('app:info'),
    openHomepage: () => ipcRenderer.invoke('app:open-homepage'),
  }),
  keys: Object.freeze({
    list: () => ipcRenderer.invoke('keys:list'),
    generate: (input) => ipcRenderer.invoke('keys:generate', input),
    importPrivate: (input) => ipcRenderer.invoke('keys:import-private', input),
    setActive: (id) => ipcRenderer.invoke('keys:set-active', id),
    exportPublic: (id) => ipcRenderer.invoke('keys:export-public', id),
    exportPrivate: (id) => ipcRenderer.invoke('keys:export-private', id),
  }),
  license: Object.freeze({
    sign: (input) => ipcRenderer.invoke('license:sign', input),
    verify: (input) => ipcRenderer.invoke('license:verify', input),
  }),
  history: Object.freeze({
    list: () => ipcRenderer.invoke('history:list'),
    delete: (id) => ipcRenderer.invoke('history:delete', id),
  }),
  files: Object.freeze({
    exportLicense: (input) => ipcRenderer.invoke('files:export-license', input),
    placeLicense: (input) => ipcRenderer.invoke('files:place-license', input),
  }),
  machine: Object.freeze({
    local: () => ipcRenderer.invoke('machine:local'),
  }),
  runtime: Object.freeze({
    info: () => ipcRenderer.invoke('runtime:info'),
    chooseTarget: () => ipcRenderer.invoke('runtime:choose-target'),
    launch: (input) => ipcRenderer.invoke('runtime:launch', input),
    stop: () => ipcRenderer.invoke('runtime:stop'),
  }),
  deploy: Object.freeze({
    info: () => ipcRenderer.invoke('deploy:info'),
    chooseSource: () => ipcRenderer.invoke('deploy:choose-source'),
    selectLicense: id => ipcRenderer.invoke('deploy:select-license', id),
    start: () => ipcRenderer.invoke('deploy:start'),
    reset: () => ipcRenderer.invoke('deploy:reset'),
    launch: () => ipcRenderer.invoke('deploy:launch'),
    stop: () => ipcRenderer.invoke('deploy:stop'),
    openFolder: () => ipcRenderer.invoke('deploy:open-folder'),
    onChanged: callback => {
      if (typeof callback !== 'function') return () => {};
      const listener = (_event, snapshot) => {
        try { callback(snapshot); } catch { /* renderer error must not stop worker progress */ }
      };
      ipcRenderer.on('deploy:changed', listener);
      return () => ipcRenderer.removeListener('deploy:changed', listener);
    },
  }),
  clipboard: Object.freeze({
    writeText: (text) => ipcRenderer.invoke('clipboard:write', String(text)),
  }),
}));
