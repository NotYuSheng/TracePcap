/**
 * Reads a network bundle's tar (#482) without loading it: each entry is a slice of the file, so a
 * capture goes to the upload as-is, however large. Plain ustar, as the backend writes it.
 */
export interface TarEntry {
  name: string;
  size: number;
  /** The entry's bytes, as a slice of the archive (nothing is read until it's used). */
  blob: Blob;
}

const BLOCK = 512;

function field(bytes: Uint8Array, at: number, len: number): string {
  let end = at;
  while (end < at + len && bytes[end] !== 0) end++;
  return new TextDecoder().decode(bytes.subarray(at, end));
}

export async function readTar(archive: Blob): Promise<TarEntry[]> {
  const entries: TarEntry[] = [];
  let at = 0;
  while (at + BLOCK <= archive.size) {
    const header = new Uint8Array(await archive.slice(at, at + BLOCK).arrayBuffer());
    if (header.every(b => b === 0)) break; // the end
    const prefix = field(header, 345, 155);
    const name = (prefix ? `${prefix}/` : '') + field(header, 0, 100);
    const size = parseInt(field(header, 124, 12).trim() || '0', 8);
    if (!Number.isFinite(size) || size < 0) throw new Error(`Not a readable bundle: entry "${name}" has no size.`);
    const type = String.fromCharCode(header[156] || 48);
    const start = at + BLOCK;
    if (type === '0' || type === '\0') entries.push({ name, size, blob: archive.slice(start, start + size) });
    at = start + Math.ceil(size / BLOCK) * BLOCK;
  }
  return entries;
}
