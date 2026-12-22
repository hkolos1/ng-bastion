// INTENTIONALLY VULNERABLE Capacitor configuration (NGB137, NGB138, NGB140).
import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.example.showcase',
  appName: 'Showcase',
  webDir: 'www',
  server: {
    url: 'http://192.168.1.20:4200', // NGB137: forgotten live reload
    cleartext: true,
    allowNavigation: ['*'], // NGB138
  },
  android: {
    allowMixedContent: true,
    webContentsDebuggingEnabled: true, // NGB140
  },
};

export default config;
