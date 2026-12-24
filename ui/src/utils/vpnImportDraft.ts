import type { VpnImportFileError } from './vpnImportFile';

type FileError = VpnImportFileError['code'] | 'read';
interface Draft {
  text: string;
  name: string;
  manualName: boolean;
  reading: number | null;
  error: FileError | null;
  rejectedLines: string[];
}
type Action =
  | { type: 'text' | 'name'; value: string }
  | { type: 'report'; lines: string[] }
  | { type: 'submitting' }
  | { type: 'select'; id: number }
  | { type: 'cancel'; id: number }
  | { type: 'loaded'; id: number; filename: string; text: string }
  | { type: 'failed'; id: number; error: FileError }
  | { type: 'finished'; added: number; rejected: number };

export const blankVpnImportDraft: Draft = { text: '', name: '', manualName: false, reading: null, error: null, rejectedLines: [] };

export function reduceVpnImportDraft(draft: Draft, action: Action): Draft {
  switch (action.type) {
    case 'report':
      return { ...draft, rejectedLines: action.lines };
    case 'submitting':
      return { ...draft, rejectedLines: [] };
    case 'text':
      return { ...draft, text: action.value, reading: null, error: null, rejectedLines: [] };
    case 'name':
      return { ...draft, name: action.value, manualName: Boolean(action.value.trim()) };
    case 'select':
      return { ...draft, reading: action.id, error: null, rejectedLines: [] };
    case 'cancel':
      return draft.reading === action.id ? { ...draft, reading: null } : draft;
    case 'loaded': {
      if (draft.reading !== action.id) return draft;
      const dot = action.filename.lastIndexOf('.');
      const stem = (dot > 0 ? action.filename.slice(0, dot) : action.filename).trim();
      return { ...draft, reading: null, error: null, text: action.text, name: draft.manualName ? draft.name : stem };
    }
    case 'failed':
      return draft.reading === action.id ? { ...draft, reading: null, error: action.error } : draft;
    case 'finished':
      return action.added > 0 || action.rejected === 0 ? blankVpnImportDraft : draft;
  }
}
