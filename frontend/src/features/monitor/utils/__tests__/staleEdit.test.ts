import { describe, expect, it } from 'vitest';
import { staleEditMessage } from '../staleEdit';

describe('staleEditMessage (#444)', () => {
  it('reads a stale-edit conflict, and only that', () => {
    const stale = { response: { status: 409, data: { errorCode: 'STALE_EDIT', message: 'This network was changed by someone else since you opened it.' } } };
    expect(staleEditMessage(stale)).toBe('This network was changed by someone else since you opened it.');
    expect(staleEditMessage({ response: { status: 409, data: { message: 'This file has already been uploaded' } } })).toBeNull();
    expect(staleEditMessage({ response: { status: 500 } })).toBeNull();
    expect(staleEditMessage(new Error('network down'))).toBeNull();
  });
});
