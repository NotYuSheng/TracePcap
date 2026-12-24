import { describe, expect, it } from 'vitest';
import {
  EMPTY_MAP_EDITS,
  MAX_KNOWN_DEVICES,
  newSinceArranged,
  normalizeMapEdits,
  withKnown,
} from '../networkMapEdits';

describe('devices new since the map was arranged (#649)', () => {
  it('lists the devices the saved map did not know', () => {
    const edits = withKnown(EMPTY_MAP_EDITS, ['10.0.0.2', '10.0.0.1']);
    expect(edits.known).toEqual(['10.0.0.1', '10.0.0.2']);
    expect(newSinceArranged(['10.0.0.1', '10.0.0.2', '10.0.0.9'], edits)).toEqual(['10.0.0.9']);
  });

  it('lists none for a map that never recorded its devices', () => {
    expect(newSinceArranged(['10.0.0.9'], normalizeMapEdits({ placements: { a: 'b' } }))).toEqual([]);
  });

  it('records none past the cap, so a huge capture lists none rather than all', () => {
    const many = Array.from({ length: MAX_KNOWN_DEVICES + 1 }, (_, i) => `n${i}`);
    expect(withKnown(EMPTY_MAP_EDITS, many).known).toEqual([]);
  });
});
