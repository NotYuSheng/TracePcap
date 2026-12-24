/** The page numbers to show: a window around the current page, with the first and last, and gaps. */
export function pageWindow(current: number, total: number, size: number): (number | 'gap')[] {
  if (total <= size + 2) return Array.from({ length: total }, (_, i) => i + 1);
  let start = Math.max(2, current - Math.floor(size / 2));
  const end = Math.min(total - 1, start + size - 1);
  start = Math.max(2, end - size + 1);
  const out: (number | 'gap')[] = [1];
  if (start > 2) out.push('gap');
  for (let p = start; p <= end; p++) out.push(p);
  if (end < total - 1) out.push('gap');
  out.push(total);
  return out;
}
