---
'@ngbastion/rules': minor
---

Add rules NGB131–NGB140 for Angular apps shipped with Electron, Capacitor or Cordova: weakened renderer isolation, disabled web security, unchecked `shell.openExternal()` URLs, generic IPC exposed to the page, permission and certificate handlers that accept everything, cleartext traffic, wildcard navigation, credentials in unencrypted mobile storage, and web view debugging in release builds. Electron main and preload scripts outside the Angular tsconfig are analyzed too.
