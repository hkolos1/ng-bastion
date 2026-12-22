import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const nginx = (text: string, name = 'nginx.conf') => findings('NGB129', { 'src/main.ts': 'export {};', [name]: text });

describe('NGB129 nginx alias path traversal', () => {
  it('reports prefix locations without a trailing slash', async () => {
    const res = await nginx(`server {
  listen 80;
  location /assets {
    expires 1y;
    alias /srv/app/assets/;
  }
  location ^~ /media { if ($request_method = GET) { alias "/srv/media/"; } }
  location /i18n { alias \${WEB_ROOT}/i18n/; }
}`);
    expect(res.map((f) => f.location.line)).toEqual([3, 7, 8]);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
    expect(res[0]!.message).toContain('/assets../');
  });

  it('finds files in an nginx folder and templates', async () => {
    expect(await nginx('server { location /a { alias /srv/a/; } }', 'docker/nginx/default')).toHaveLength(1);
    expect(await nginx('server { location /a { alias /srv/a/; } }', 'ops/site.conf.template')).toHaveLength(1);
  });

  it('safe: both slashes, exact and regex locations, root', async () => {
    expect(await nginx(String.raw`server {
  location /assets/ { alias /srv/app/assets/; }
  location = /status { alias /srv/status/; }
  location ~ ^/v\d{1,3}/(.+)$ { alias /srv/v/$1/; }
  location /img { root /srv/; }
  location /doc { alias /srv/doc; }
}`)).toEqual([]);
  });

  it('false-positive regression: comments, other .conf formats, nested locations', async () => {
    expect(await nginx('server {\n  # location /a { alias /srv/a/; }\n  location /a { location /a/b/ { alias /srv/b/; } }\n}')).toEqual([]);
    expect(await nginx('alias /srv/a/\n[location /a]\n', 'app.conf')).toEqual([]);
  });
});
