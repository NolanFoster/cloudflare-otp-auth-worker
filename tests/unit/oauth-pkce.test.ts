import { describe, it, expect } from 'vitest';
import {
  isValidCodeChallenge,
  isValidCodeVerifier,
  isAllowedCodeChallengeMethod,
  computeS256Challenge,
  verifyPkceS256
} from '@/oauth/pkce';

describe('PKCE S256', () => {
  it('rejects plain method', () => {
    expect(isAllowedCodeChallengeMethod('plain')).toBe(false);
    expect(isAllowedCodeChallengeMethod('S256')).toBe(true);
  });

  it('validates challenge and verifier lengths/charset', () => {
    expect(isValidCodeChallenge('a'.repeat(42))).toBe(false);
    const challenge = 'A'.repeat(43);
    expect(isValidCodeChallenge(challenge)).toBe(true);
    expect(isValidCodeVerifier('abc')).toBe(false);
    expect(isValidCodeVerifier(`${'a'.repeat(43)}~._-`)).toBe(true);
  });

  it('verifies S256 challenge', async () => {
    const verifier = 'a'.repeat(64);
    const challenge = await computeS256Challenge(verifier);
    expect(await verifyPkceS256(verifier, challenge)).toBe(true);
    expect(await verifyPkceS256(verifier, 'B'.repeat(43))).toBe(false);
  });
});
