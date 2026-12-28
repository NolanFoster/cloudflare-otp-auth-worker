import { describe, expect, it } from 'vitest';
import { accentTints, contrast } from '@/oauth/ui';

type Rgb = [number, number, number];
const rgb = (css: string) => css.match(/\d+/g)!.map(Number) as Rgb;

describe('sign-in page colours', () => {
  it.each(['#2563eb', '#0d9488', '#000', '#fff', '#ffe600', '#f0f', '#7f7f7f', '#abc'])(
    'keeps text readable for accent %s',
    (accent) => {
      const t = accentTints(accent);
      expect(contrast([255, 255, 255], rgb(t.fill))).toBeGreaterThanOrEqual(4.5);
      // Links sit on the page background, focus rings on the card.
      for (const ground of [[245, 245, 247], [255, 255, 255]] as Rgb[]) {
        expect(contrast(rgb(t.onLight), ground)).toBeGreaterThanOrEqual(4.5);
      }
      for (const ground of [[0, 0, 0], [28, 28, 30]] as Rgb[]) {
        expect(contrast(rgb(t.onDark), ground)).toBeGreaterThanOrEqual(4.5);
      }
    }
  );

  it('leaves an accent that is already readable alone', () => {
    expect(accentTints('#1b3b9f').fill).toBe('rgb(27 59 159)');
  });
});
