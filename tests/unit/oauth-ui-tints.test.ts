import { describe, expect, it } from 'vitest';
import { accentTints, contrast } from '@/oauth/ui';

type Rgb = [number, number, number];
const numbers = (css: string) => css.match(/[\d.]+/g)!.map(Number);
const rgb = (css: string) => numbers(css).slice(0, 3) as Rgb;

describe('sign-in page colours', () => {
  it.each(['#2563eb', '#0d9488', '#000', '#fff', '#ffe600', '#f0f', '#7f7f7f', '#abc'])(
    'keeps text readable for accent %s',
    (accent) => {
      const t = accentTints(accent);
      const [r, g, b, alpha] = numbers(t.glass);
      const overWhite = [r, g, b].map((v) => Math.round(v * alpha + 255 * (1 - alpha))) as Rgb;
      expect(contrast([255, 255, 255], overWhite)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(rgb(t.onLight), rgb(t.washLight))).toBeGreaterThanOrEqual(4.5);
      expect(contrast(rgb(t.onDark), rgb(t.washDark))).toBeGreaterThanOrEqual(4.5);
      // Body and muted text on the coloured background.
      expect(contrast([67, 78, 88], rgb(t.washLight))).toBeGreaterThanOrEqual(4.5);
      expect(contrast([181, 191, 201], rgb(t.washDark))).toBeGreaterThanOrEqual(4.5);
    }
  );

  it('leaves an accent that is already readable alone', () => {
    expect(accentTints('#1b3b9f').glass).toBe('rgb(27 59 159 / 0.88)');
  });
});
