import { describe, expect, it } from 'vitest';
import { readableTextOn } from '../readableText';

describe('readableTextOn', () => {
  it('puts white on dark colours and dark text on light ones', () => {
    expect(readableTextOn('#1d4ed8')).toBe('#fff');
    expect(readableTextOn('#dc2626')).toBe('#fff');
    expect(readableTextOn('#f39c12')).toBe('#1a1a1a');
    expect(readableTextOn('#f1c40f')).toBe('#1a1a1a');
    expect(readableTextOn('#fff')).toBe('#1a1a1a');
  });

  it('falls back to white for anything it cannot read', () => {
    expect(readableTextOn(undefined)).toBe('#fff');
    expect(readableTextOn('var(--primary)')).toBe('#fff');
  });
});
