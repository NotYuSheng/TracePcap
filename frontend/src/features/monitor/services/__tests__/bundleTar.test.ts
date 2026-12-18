import { describe, expect, it } from 'vitest';
import { readTar } from '../bundleTar';

/** One ustar entry, as the backend's TarWriter writes it. */
function entry(name: string, body: string): Uint8Array<ArrayBuffer> {
  const data = new TextEncoder().encode(body);
  const header = new Uint8Array(512);
  header.set(new TextEncoder().encode(name), 0);
  header.set(new TextEncoder().encode(data.length.toString(8).padStart(11, '0')), 124);
  header[156] = 48; // '0'
  header.set(new TextEncoder().encode('ustar\u000000'), 257);
  const padded = new Uint8Array(Math.ceil(data.length / 512) * 512);
  padded.set(data);
  const out = new Uint8Array(512 + padded.length);
  out.set(header);
  out.set(padded, 512);
  return out;
}

describe('readTar', () => {
  it('finds each entry as a slice of the archive', async () => {
    const tar = new Blob([entry('network.json', '{"format":"tracepcap.network"}'), entry('captures/001-a.pcap', 'x'.repeat(700)), new Uint8Array(1024)]);
    const entries = await readTar(tar);
    expect(entries.map(e => [e.name, e.size])).toEqual([
      ['network.json', 30],
      ['captures/001-a.pcap', 700],
    ]);
    expect(await entries[0].blob.text()).toBe('{"format":"tracepcap.network"}');
    expect((await entries[1].blob.text()).length).toBe(700);
  });
});
