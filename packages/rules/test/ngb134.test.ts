import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const expose = (api: string, extra = '') => `import { contextBridge, ipcRenderer } from 'electron';\n${extra}\ncontextBridge.exposeInMainWorld('api', ${api});`;

describe('NGB134 generic Electron IPC exposed to the page', () => {
  it.each([
    ['ipcRenderer', 'high'],
    ['{ ipcRenderer }', 'high'],
    ['{ ...ipcRenderer }', 'high'],
    ['{ send: ipcRenderer.send }', 'high'],
    ['{ invoke: ipcRenderer.invoke.bind(ipcRenderer) }', 'high'],
    ['{ send: (channel: string, data: unknown) => ipcRenderer.send(channel, data) }', 'high'],
    ['{ invoke(...args: [string, unknown]) { const [channel, ...rest] = args; return ipcRenderer.invoke(channel, ...rest); } }', 'high'],
    ['{ send: (...args: [string]) => ipcRenderer.send(...args) }', 'high'],
    ['{ on: (channel: string, cb: () => void) => { ipcRenderer.on(channel, () => cb()); } }', 'medium'],
  ])('reports %s', async (api, severity) => {
    const res = await one('NGB134', expose(api));
    expect(res.map((f) => [f.severity, f.confidence])).toEqual([[severity, 'high']]);
  });

  it('reports one finding per bridge, through constants, in preload scripts outside the program', async () => {
    const res = await findings('NGB134', { 'src/main.ts': 'export {};', 'electron/preload.js': `const { contextBridge, ipcRenderer } = require('electron');
const send = (channel, data) => ipcRenderer.send(channel, data);
function invoke(channel) { return ipcRenderer.invoke(channel); }
const api = { send, invoke, on: (channel, cb) => ipcRenderer.on(channel, cb) };
contextBridge.exposeInMainWorld('electron', api);` });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'high', location: { file: 'electron/preload.js', line: 2 } });
    expect(res[0]!.evidence).toHaveLength(3);
  });

  it('safe: fixed or prefixed channels, channel allowlists', async () => {
    expect(await one('NGB134', expose(`{
  save: (data: unknown) => ipcRenderer.invoke('report:save', data),
  onUpdate: (cb: (v: string) => void) => ipcRenderer.on('update', (_e, v) => cb(v)),
  plugin: (name: string) => ipcRenderer.invoke(\`plugin:\${name}\`),
  send: (channel: string) => { if (CHANNELS.includes(channel)) ipcRenderer.send(channel); },
  invoke: (channel: string) => { if (!CHANNELS.includes(channel)) throw new Error('channel'); return ipcRenderer.invoke(channel); },
}`, `const CHANNELS = ['a', 'b'];`))).toEqual([]);
  });

  it('lowers confidence when a project function checks the channel', async () => {
    const res = await one('NGB134', expose('{ send: (channel: string) => { assertChannel(channel); ipcRenderer.send(channel); } }', 'function assertChannel(c: string) { if (c !== "a") throw new Error(c); }'));
    expect(res.map((f) => f.confidence)).toEqual(['low']);
  });

  it('false-positive regression: IPC inside the preload only, look-alike bridges', async () => {
    expect(await one('NGB134', `import { ipcRenderer } from 'electron';
export const send = (channel: string) => ipcRenderer.send(channel);`)).toEqual([]);
    expect(await one('NGB134', `import { ipcRenderer } from './my-electron-bus';
import { contextBridge } from 'electron';
contextBridge.exposeInMainWorld('api', { send: (c: string) => ipcRenderer.send(c) });`)).toEqual([]);
  });
});
