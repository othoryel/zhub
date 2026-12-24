// Keep the file picker bounded like the smart importer's subscription reader.
const MAX_IMPORT_FILE_BYTES = 16 * 1024 * 1024;

export class VpnImportFileError extends Error {
  readonly code: 'size' | 'empty' | 'encoding';

  constructor(code: VpnImportFileError['code']) {
    super(code);
    this.code = code;
  }
}

// Blob.text() always uses UTF-8, even for files exported with a Windows UTF-16 BOM.
export async function readVpnImportFile(file: Blob): Promise<string> {
  if (file.size > MAX_IMPORT_FILE_BYTES) throw new VpnImportFileError('size');
  if (file.size === 0) throw new VpnImportFileError('empty');
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le'
    : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be'
    : 'utf-8';
  const hasUtf8Bom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  let text: string;
  try {
    // Preserve Blob.text()'s UTF-8 behavior for legacy comments without a BOM.
    text = new TextDecoder(encoding, { fatal: hasUtf8Bom || encoding !== 'utf-8' }).decode(bytes);
  } catch {
    throw new VpnImportFileError('encoding');
  }
  if (text.includes('\0')) throw new VpnImportFileError('encoding');
  if (!text.trim()) throw new VpnImportFileError('empty');
  return text;
}
