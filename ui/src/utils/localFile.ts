import { invoke, isTauri } from '@tauri-apps/api/core';

const images: Record<string, string> = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  avif: 'image/avif', webp: 'image/webp',
};

export function decodePickedFile(data: ArrayBuffer): File | null {
  const view = new Uint8Array(data);
  if (!view.length) return null;
  const separator = view.indexOf(0);
  if (separator <= 0) throw new Error('read');
  const name = new TextDecoder().decode(view.subarray(0, separator));
  const ext = name.split('.').pop()?.toLowerCase() ?? '';
  return new File([data.slice(separator + 1)], name, { type: images[ext] ?? 'application/octet-stream' });
}

export async function browseLocalFile(
  kind: 'backup' | 'strategy' | 'image',
  input: HTMLInputElement | null,
  ru: boolean,
  accept: (file: File) => Promise<void>,
  onError: (message: string) => void,
) {
  if (!isTauri() || !navigator.userAgent.includes('Windows')) {
    input?.click();
    return;
  }
  try {
    const file = decodePickedFile(await invoke<ArrayBuffer>('pick_local_file', { kind }));
    if (file) await accept(file);
  } catch (e) {
    onError(String(e) === 'size'
      ? (ru ? 'Файл слишком большой' : 'File too large')
      : String(e) === 'empty'
        ? (ru ? 'Файл пуст' : 'Empty file')
        : (ru ? 'Не удалось открыть файл' : 'Could not open file'));
  }
}
