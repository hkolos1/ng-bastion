import OpenAI from 'openai';
import { createClient } from '@supabase/supabase-js';

declare const environment: { openAiKey: string; supabaseUrl: string; supabaseServiceRoleKey: string };

/** AI assistant that talks to its providers directly from the browser (synthetic; no real keys). */
export function assistantClients() {
  // NGB123: the provider key is part of the bundle; the opt-in silences the SDK's own warning.
  const ai = new OpenAI({ apiKey: environment.openAiKey, dangerouslyAllowBrowser: true });
  // NGB122: the service-role key bypasses row-level security for everyone who extracts it.
  const history = createClient(environment.supabaseUrl, environment.supabaseServiceRoleKey);
  return { ai, history };
}
