export function duration(seconds: number) {
  const n = Math.max(0, Math.floor(seconds));
  return [Math.floor(n / 3600), Math.floor(n / 60) % 60, n % 60]
    .map(x => String(x).padStart(2, '0')).join(':');
}

export function bytes(value: number, ru: boolean) {
  const units = ru ? ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ'] : ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return value.toFixed(i === 0 || value >= 100 ? 0 : 1).replace('.', ru ? ',' : '.') + ' ' + units[i];
}

export function speed(current: number, previous: number, elapsedMs: number) {
  return elapsedMs > 0 && current >= previous ? (current - previous) * 1000 / elapsedMs : null;
}
