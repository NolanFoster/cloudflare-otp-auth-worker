import { describe, it, expect } from 'vitest';
import { normalizeResource, pickSingleResource } from '@/oauth/resource';

describe('normalizeResource', () => {
  it('lowercases scheme and host, strips default ports and trailing slash', () => {
    const r = normalizeResource('HTTPS://API.Example.COM:443/V1/');
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.resource).toBe('https://api.example.com/V1');
    }
  });

  it('preserves path case and non-default ports', () => {
    const r = normalizeResource('https://api.example.com:8443/Foo');
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.resource).toBe('https://api.example.com:8443/Foo');
    }
  });

  it('rejects fragments and userinfo', () => {
    expect(normalizeResource('https://api.example.com/x#y').ok).toBe(false);
    expect(normalizeResource('https://user:pass@api.example.com/x').ok).toBe(false);
  });

  it('rejects multiple resource params', () => {
    const r = pickSingleResource(['https://a.example.com', 'https://b.example.com']);
    expect(r.ok).toBe(false);
  });
});
