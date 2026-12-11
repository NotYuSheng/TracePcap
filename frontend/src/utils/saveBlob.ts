/**
 * Hands a downloaded blob to the browser as a file with this name. The link is put in the page and
 * the URL revoked a moment later: some browsers ignore a detached link, or cancel a download whose
 * URL is revoked before it starts.
 */
export function saveBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    a.remove();
    URL.revokeObjectURL(url);
  }, 1000);
}
