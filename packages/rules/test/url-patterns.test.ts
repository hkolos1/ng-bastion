import { describe, expect, it } from 'vitest';
import { hostPattern, protocolPattern, segmentPattern, urlPattern } from '../src/shared/url-patterns.js';

const host = (re: RegExp) => urlPattern(re.toString()).host;

describe('regular expressions as URL validation', () => {
  it.each([
    /^https:\/\/example\.com\//, /^https?:\/\/example\.com$/, /^https:\/\/example\.com(\/|$)/, /^https:\/\/example\.com(?:[/?#]|$)/i,
    /^https:\/\/([a-z0-9-]+\.)*example\.com\//, /^https:\/\/[\w-]+\.example\.com\//, /^https:\/\/example\.com(\/.*)?$/, /^https:\/\/localhost:4200\//,
    /^(https?):\/\/example\.com\//, /^\/(?!\/)/, /^\/[^/]/, /^\/[^/\\]/, /^\/$|^\/(?![/\\])/, /^https:\/\/(app|www)\.example\.com\//,
  ])('strong: %s', (re) => expect(host(re)).toBe('strong'));

  it.each([
    /^https:\/\/example.com\//, /^https:\/\/api.example\.com\//, /^https:\/\/example\.com/, /https:\/\/example\.com\//, /^https:\/\/example\.com\//m,
    /^https:\/\/example\.com\/|evil/, /^https:\/\/[\w.-]+\//, /^https:\/\/[\w-]+\.com\//, /^https:\/\/[^/]+\.example\.com\//, /^https:\/\/[\S]+\.example\.com\//,
    /^https:\/\/[.-9]+\.example\.com\//, /^https:\/\/.*\.example\.com\//, /^https:\/\/[\w-]+example\.com\//, /^https:\/\/example\.com(\/.*)?/, /^https:\/\/example\.com\/?/,
    /^\//, /^\/[^/]*/, /^\/[\w/]+$/, /^\/\w*/, /^(https:\/\/example\.com\/)?/, /^https:\/\/example\.com\/*/,
  ])('weak: %s', (re) => expect(host(re)).toBe('weak'));

  it('scheme patterns', () => {
    for (const re of [/^https?:\/\//i, /^https:/, /^(https?:)\/\//, /^(?:http|https):\/\//]) expect(urlPattern(re.toString()).scheme, String(re)).toBe(true);
    for (const re of [/https?:/, /^(https?:\/\/)?/, /^https?:|x/, /^https?:\/\//m, /^[a-z]+:/, /^https?/]) expect(urlPattern(re.toString()).scheme, String(re)).toBe(false);
    expect(protocolPattern('/^https?:$/')).toBe(true);
    expect(protocolPattern('/s?:$/')).toBe(false);
  });

  it('host name patterns', () => {
    for (const re of [/^example\.com$/, /(^|\.)example\.com$/, /^(.+\.)?example\.com$/, /^([\w-]+\.)*example\.com$/]) expect(hostPattern(re.toString()), String(re)).toBe('strong');
    for (const re of [/example\.com$/, /^example.com$/, /^example\.com/, /^.*example\.com$/, /(^|.)example\.com$/, /^example\.com$/m, /^\S+example\.com$/]) expect(hostPattern(re.toString()), String(re)).toBe('weak');
  });

  it('path segment patterns', () => {
    for (const re of [/^[\w-]{11}$/, /^\d+$/, /^[0-9a-f-]{36}$/, /^[A-Za-z0-9_-]+$/, /^(?:[a-z]+|\d+)$/, /^[\w.-]+$/, /^v\d+$/]) expect(segmentPattern(re.toString()), String(re)).toBe(true);
    for (const re of [/^.*$/, /^[^/]+$/, /[\w-]+/, /^[\w-]+/, /^[\w/]+$/, /^\S+$/, /^[.-9]+$/, /^[A-z]+$/, /^\d+$/m, /^\d+$|x/, /^[\w%]+$/, /^\W+$/, /^[\W]+$/]) expect(segmentPattern(re.toString()), String(re)).toBe(false);
  });

  it('long hostile patterns are matched in bounded time', () => {
    const long = `/^${'[a-z0-9-]+\\.'.repeat(40)}${'a'.repeat(200)}!/`;
    const t = Date.now();
    urlPattern(long);
    urlPattern(`/^https:\\/\\/${'(a|b)\\.'.repeat(40)}${'a'.repeat(200)}!/`);
    urlPattern(`/^https:\\/\\/${'a\\.'.repeat(60)}!/`);
    hostPattern(long);
    segmentPattern(`/^(${'a'.repeat(200)}!)$/`);
    segmentPattern(`/^${'(a|b)'.repeat(100)}!$/`);
    expect(Date.now() - t).toBeLessThan(500);
  });
});
