// INTENTIONALLY VULNERABLE: credentials in unencrypted mobile storage (NGB139).
import { Preferences } from '@capacitor/preferences';

interface DeviceSession {
  refreshToken: string;
  theme: string;
}

export async function rememberSession(session: DeviceSession): Promise<void> {
  // NGB139: SharedPreferences / UserDefaults are not encrypted.
  await Preferences.set({ key: 'refresh_token', value: session.refreshToken });
  // Safe: a setting.
  await Preferences.set({ key: 'theme', value: session.theme });
}
