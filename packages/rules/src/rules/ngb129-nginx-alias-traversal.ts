import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { nginxFiles, walkNginx } from '../shared/nginx.js';

export const ngb129 = defineRule({
  meta: {
    id: 'NGB129',
    name: 'nginx alias path traversal',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-22'],
    docs: {
      description:
        'Reads nginx configuration in the repository and reports prefix locations without a trailing slash that use an `alias` with one, for example `location /assets { alias /srv/app/assets/; }`. Requests can then leave the aliased directory by one level.',
      rationale:
        'nginx replaces the matched prefix with the alias and appends the rest of the path. With the slash missing in the location, `/assets../main.js` matches it and becomes `/srv/app/assets/../main.js`. Attackers use this to download files next to the public folder: server bundles, `.env` files, source code or Git data. Angular apps are often served by a small custom nginx configuration that contains exactly this pattern.',
      patterns: [
        '`location /prefix { alias /path/; }` and `location ^~ /prefix { alias /path/; }`, also when the `alias` is inside an `if` block or uses variables',
        'Files: `*.conf`, `*.conf.template`, `*.nginx`, and files below `nginx`, `sites-available` and `sites-enabled` folders; comments and quoted values are handled',
        'Not reported: a location with a trailing slash, exact (`=`), regular expression and named locations, `alias` without a trailing slash, and `root`',
      ],
      limitations: [
        'Regular expression locations with an unsafe capture (`location ~ ^/files(.*) { alias /srv/files/$1; }`) are not analyzed.',
        'Included files are read on their own; locations created by templating tools are visible only if the file is valid nginx syntax.',
      ],
      falsePositives: [
        'A directory whose parent contains only public files; the configuration still breaks as soon as something else is stored there.',
      ],
      remediation:
        'End both with a slash (`location /assets/ { alias /srv/app/assets/; }`), or use `root` when the location matches the last part of the path.',
      example: {
        unsafe: `location /assets {
  alias /srv/app/assets/;
}`,
        safe: `location /assets/ {
  alias /srv/app/assets/;
}`,
      },
      references: [
        { title: 'nginx — alias', url: 'https://nginx.org/en/docs/http/ngx_http_core_module.html#alias' },
        { title: 'Acunetix — Path traversal via misconfigured nginx alias', url: 'https://www.acunetix.com/vulnerabilities/web/path-traversal-via-misconfigured-nginx-alias/' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const f of nginxFiles(ctx)) {
      walkNginx(f.directives, (d, parents) => {
        const target = d.args[0];
        if (d.name !== 'alias' || !target?.endsWith('/')) return;
        const location = [...parents].reverse().find((p) => p.name === 'location');
        const [modifier, prefix] = location?.args.length === 2 ? location.args : [undefined, location?.args[0]];
        if (!location || !prefix?.startsWith('/') || prefix.endsWith('/') || (modifier !== undefined && modifier !== '^~')) return;
        findings.push({
          location: f.loc(location),
          message: `${relative(ctx, f.file)}: location ${prefix} has no trailing slash but its alias ${target} has one; a request for ${prefix}../ reads files outside that directory.`,
          confidence: 'high',
          evidenceKind: 'pattern',
          evidence: [`location ${location.args.join(' ')}`, `alias ${target}`],
        });
      });
    }
    return findings;
  },
});
