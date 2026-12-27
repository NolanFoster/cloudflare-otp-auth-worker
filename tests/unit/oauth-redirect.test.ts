import { describe, it, expect } from 'vitest';
import {
  validateRedirectUri,
  validateRedirectUriList,
  redirectUriMatchesRegistered,
  exactRedirectMatch
} from '@/oauth/redirect';

describe('redirect_uri validation', () => {
  it('allows https and http loopback 127.0.0.1 / [::1]', () => {
    expect(validateRedirectUri('https://app.example.com/cb').ok).toBe(true);
    expect(validateRedirectUri('http://127.0.0.1:54321/cb').ok).toBe(true);
    expect(validateRedirectUri('http://[::1]:54321/cb').ok).toBe(true);
  });

  it('rejects localhost, fragments, userinfo, javascript, wildcards', () => {
    expect(validateRedirectUri('http://localhost:3000/cb').ok).toBe(false);
    expect(validateRedirectUri('https://app.example.com/cb#x').ok).toBe(false);
    expect(validateRedirectUri('https://user:pass@app.example.com/cb').ok).toBe(false);
    expect(validateRedirectUri('javascript:alert(1)').ok).toBe(false);
    expect(validateRedirectUri('https://app.example.com/*/cb').ok).toBe(false);
    expect(validateRedirectUri('https://app.example.com/cb\n').ok).toBe(false);
  });

  it('caps 1..5 URIs', () => {
    expect(validateRedirectUriList([]).ok).toBe(false);
    expect(
      validateRedirectUriList([
        'https://a.example.com/1',
        'https://a.example.com/2',
        'https://a.example.com/3',
        'https://a.example.com/4',
        'https://a.example.com/5',
        'https://a.example.com/6'
      ]).ok
    ).toBe(false);
  });

  it('allows loopback port variance only for http 127.0.0.1/[::1]', () => {
    const registered = ['http://127.0.0.1:1000/cb'];
    expect(redirectUriMatchesRegistered('http://127.0.0.1:2000/cb', registered)).toBe(true);
    expect(redirectUriMatchesRegistered('http://127.0.0.1:2000/other', registered)).toBe(false);
    expect(
      redirectUriMatchesRegistered('https://127.0.0.1:2000/cb', ['https://127.0.0.1:1000/cb'])
    ).toBe(false);
  });

  it('binds auth code to exact redirect_uri including port', () => {
    expect(exactRedirectMatch('http://127.0.0.1:1/cb', 'http://127.0.0.1:2/cb')).toBe(false);
    expect(exactRedirectMatch('http://127.0.0.1:1/cb', 'http://127.0.0.1:1/cb')).toBe(true);
  });
});
