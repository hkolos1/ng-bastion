// INTENTIONALLY VULNERABLE preload script (NGB134).
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('desktop', {
  // NGB134: the page may call every ipcMain handler.
  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),
  // Safe: one operation, fixed channel.
  saveReport: (report) => ipcRenderer.invoke('report:save', report),
});
