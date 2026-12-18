import { describe, expect, it } from 'vitest';
import { describeImport } from '../describeImport';

describe('describeImport', () => {
  it('names what came in, leaving out kinds with none', () => {
    expect(
      describeImport({
        networkId: 'n',
        name: 'HQ',
        imported: { subnet_definitions: 12, device_links: 1, ip_org_rules: 0, something_new: 2 },
        skipped: [],
      }),
    ).toBe('12 subnet labels, 1 device link, 2 something new');
  });

  it('says so when only the settings came in', () => {
    expect(describeImport({ networkId: 'n', name: 'HQ', imported: { device_links: 0 }, skipped: [] })).toBe(
      'its settings only',
    );
  });
});
