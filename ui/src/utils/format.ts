export function formatBytes(bytes: number, ru = false): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return ru ? '0 Б' : '0 B';
  const units = ru ? ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'] : ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0
    ? `${Math.round(val)} ${units[idx]}`
    : `${val.toLocaleString(ru ? 'ru-RU' : 'en-US', { maximumFractionDigits: val >= 100 ? 0 : 1 })} ${units[idx]}`;
}
