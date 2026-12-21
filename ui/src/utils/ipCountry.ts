export function addressBytes(raw: string): Uint8Array | null {
  const value = raw.trim().replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    const octets = value.split('.').map(Number);
    return octets.some((n) => n > 255) ? null : new Uint8Array(octets);
  }
  if (!value.includes(':') || !/^[a-f0-9:.]+$/i.test(value)) return null;
  try {
    const hex = new URL('https://[' + value + ']/').hostname.slice(1, -1);
    const [before, after] = hex.split('::');
    const left = before ? before.split(':') : [];
    const right = after ? after.split(':') : [];
    const parts = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
    const bytes = new Uint8Array(16);
    parts.forEach((v, i) => {
      const n = parseInt(v, 16);
      bytes[i * 2] = n >> 8;
      bytes[i * 2 + 1] = n;
    });
    return bytes;
  } catch {
    return null;
  }
}
export function lookupCountry(ip: Uint8Array, db: Uint8Array) {
  const width = ip.length + 2;
  let lo = 0,
    hi = Math.floor(db.length / width);
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    let cmp = 0;
    for (let j = 0; j < ip.length && !cmp; j++) cmp = db[mid * width + j] - ip[j];
    if (cmp <= 0) lo = mid + 1;
    else hi = mid;
  }
  if (!lo) return '';
  const code = String.fromCharCode(db[lo * width - 2], db[lo * width - 1]);
  return /^[A-Z]{2}$/.test(code) ? code : '';
}
