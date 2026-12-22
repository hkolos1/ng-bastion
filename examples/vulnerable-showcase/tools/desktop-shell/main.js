// INTENTIONALLY VULNERABLE Electron main process (NGB131, NGB132, NGB133, NGB135, NGB136, NGB140).
// It lives outside the Angular tsconfig, like most real main-process files.
const path = require('path');
const { app, BrowserWindow, session, shell } = require('electron');

let win;

// NGB140: any local program can attach to the renderer.
app.commandLine.appendSwitch('remote-debugging-port', '9222');

function createWindow() {
  win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: true, // NGB131
      contextIsolation: false,
      webSecurity: false, // NGB132: "fixes" CORS
    },
  });

  // NGB133: the page decides which URL (and which scheme) the operating system opens.
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });

  // Safe: only HTTPS links leave the app.
  win.webContents.on('will-navigate', (event, url) => {
    event.preventDefault();
    if (new URL(url).protocol === 'https:') shell.openExternal(url);
  });

  win.loadFile('index.html');
}

// NGB136: every invalid certificate is trusted.
app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
  event.preventDefault();
  callback(true);
});

app.whenReady().then(() => {
  // NGB135: camera, microphone, location, … for any content in the window.
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => callback(true));
  createWindow();
});
