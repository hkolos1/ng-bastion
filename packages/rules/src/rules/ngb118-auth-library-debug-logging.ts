import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import type * as ts from 'typescript';
import { is, memberName, receiverOf, strip } from '../shared/common.js';
import { configValues, devOnly, importOf, isTrue } from '../shared/library-config.js';

export const ngb118 = defineRule({
  meta: {
    id: 'NGB118',
    name: 'Auth library logs tokens or personal data',
    category: 'sensitive-data',
    defaultSeverity: 'medium',
    cwe: ['CWE-532'],
    docs: {
      description:
        "Reports debug settings of authentication libraries that write tokens or personal data to the log: `showDebugInformation: true` in angular-oauth2-oidc, `logLevel: LogLevel.Debug` in angular-auth-oidc-client and `piiLoggingEnabled: true` in MSAL, when they are not limited to development. NGB016 covers the application's own logging calls.",
      rationale:
        'These switches are turned on to debug a login problem and stay on, because nothing visible changes. angular-oauth2-oidc then prints the complete token response, including the refresh token, and angular-auth-oidc-client prints the access token each time it is stored. The console is captured by session replay and error monitoring tools, copied into support tickets, and readable on shared machines.',
      patterns: [
        '`showDebugInformation: true` in `AuthConfig`, `OAuthService.configure()` or assigned on an `OAuthService` (`angular-oauth2-oidc`)',
        '`logLevel: LogLevel.Debug` (or `1`) in `provideAuth()`, `AuthModule.forRoot()` or `OpenIdConfiguration` (`angular-auth-oidc-client`)',
        '`piiLoggingEnabled: true` in the `loggerOptions` of a `Configuration` / `PublicClientApplication` (`@azure/msal-browser`)',
        'Not reported: values computed from the environment (`!environment.production`), settings inside a development-only condition or environment file',
      ],
      limitations: [
        "oidc-client-ts `Log.setLevel(Log.DEBUG)` is not reported: the library does not log token values.",
        'Angular router tracing (`enableTracing`, `withDebugTracing()`) is not reported: Angular removes it from production builds.',
        'Whether log output is forwarded to a monitoring service is not visible.',
      ],
      falsePositives: [
        'A custom logger registered with the library may already drop or mask these messages.',
      ],
      remediation:
        'Remove the setting or bind it to the build: `showDebugInformation: isDevMode()`, `logLevel: isDevMode() ? LogLevel.Debug : LogLevel.Warn`. Leave `piiLoggingEnabled` at `false`; MSAL messages are useful without it.',
      example: {
        unsafe: `export const authConfig: AuthConfig = { issuer, clientId, responseType: 'code', showDebugInformation: true };`,
        safe: `export const authConfig: AuthConfig = { issuer, clientId, responseType: 'code', showDebugInformation: isDevMode() };`,
      },
      references: [
        { title: 'OWASP — Logging Cheat Sheet (data to exclude)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude' },
        { title: 'MSAL Browser — Logging', url: 'https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/dev/lib/msal-browser/docs/logging.md' },
        { title: 'angular-auth-oidc-client — Configuration', url: 'https://angular-auth-oidc-client.com/docs/documentation/configuration' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const report = (node: ts.Node, library: string, setting: string, what: string) => {
      if (devOnly(ctx, node)) return;
      findings.push({
        node,
        message: `${library} logs ${what} (${setting}) in every build; console output is captured by monitoring tools and readable on shared devices.`,
        confidence: 'high',
        evidenceKind: 'pattern',
        evidence: [`library: ${library}`, setting, 'no development-only condition found'],
      });
    };
    for (const p of configValues(ctx, /^angular-oauth2-oidc$/, ['AuthConfig', 'OAuthService.configure', 'provideOAuthClient'], 'showDebugInformation')) {
      if (isTrue(ctx, p.value)) report(p.node, 'angular-oauth2-oidc', 'showDebugInformation: true', 'complete token responses');
    }
    for (const a of ctx.index.assignments) {
      const recv = memberName(ctx, a.left) === 'showDebugInformation' ? receiverOf(ctx, a.left) : undefined;
      if (recv && isTrue(ctx, a.right) && is(ctx.symbols.typeOrigin(recv), 'angular-oauth2-oidc')) report(a, 'angular-oauth2-oidc', 'showDebugInformation = true', 'complete token responses');
    }
    for (const p of configValues(ctx, /^angular-auth-oidc-client$/, ['provideAuth', 'AuthModule.forRoot', 'OpenIdConfiguration', 'PassedInitialConfig'], 'logLevel')) {
      const level = strip(ctx, p.value);
      const owner = receiverOf(ctx, level);
      const debug = ctx.symbols.constantString(level) === '1' || (memberName(ctx, level) === 'Debug' && !!owner && importOf(ctx, owner)?.name === 'LogLevel');
      if (debug) report(p.node, 'angular-auth-oidc-client', 'logLevel: LogLevel.Debug', 'access tokens and authentication results');
    }
    for (const p of configValues(ctx, /^@azure\/msal-(browser|angular)$/, ['Configuration', 'PublicClientApplication', 'PublicClientApplication.createPublicClientApplication', 'createStandardPublicClientApplication', 'createNestablePublicClientApplication', 'LoggerOptions'], 'piiLoggingEnabled')) {
      if (isTrue(ctx, p.value)) report(p.node, 'MSAL', 'piiLoggingEnabled: true', 'personal data');
    }
    return findings;
  },
});
