import test from 'node:test';
import assert from 'node:assert/strict';
import { blankVpnImportDraft as blank, reduceVpnImportDraft as reduce } from '../src/utils/vpnImportDraft.ts';

const select = (d, id, filename) =>
  reduce(reduce(d, { type: 'select', id }), { type: 'loaded', id, filename, text: filename + ' contents' });

test('replacing a file replaces its inferred name; a typed name remains explicit', () => {
  const a = select(blank, 1, 'First.conf');
  assert.equal(a.name, 'First');
  assert.equal(select(a, 2, 'Профиль B.vpn').name, 'Профиль B');
  const named = reduce(a, { type: 'name', value: 'My group' });
  assert.equal(select(named, 3, 'C.conf').name, 'My group');
  assert.equal(select(reduce(named, { type: 'name', value: '' }), 4, '.config').name, '.config');
});

test('older reads and failures cannot replace a later selection', () => {
  let d = reduce(reduce(blank, { type: 'select', id: 1 }), { type: 'select', id: 2 });
  d = reduce(d, { type: 'loaded', id: 2, filename: 'B.conf', text: 'latest' });
  assert.equal(reduce(d, { type: 'loaded', id: 1, filename: 'A.conf', text: 'stale' }), d);
  assert.equal(reduce(d, { type: 'failed', id: 1, error: 'read' }), d);
});

test('typing during a file read wins; a failed selection leaves the prior draft intact', () => {
  let d = reduce(blank, { type: 'select', id: 1 });
  d = reduce(d, { type: 'text', value: 'pasted' });
  assert.equal(reduce(d, { type: 'loaded', id: 1, filename: 'A', text: 'stale' }), d);
  d = reduce(reduce(d, { type: 'select', id: 2 }), { type: 'failed', id: 2, error: 'encoding' });
  assert.equal(d.text, 'pasted');
  assert.equal(d.error, 'encoding');
  assert.equal(d.reading, null);
});

test('retain a wholly rejected draft; clear a successful or partially successful import', () => {
  const draft = select(blank, 1, 'Source.conf');
  assert.equal(reduce(draft, { type: 'finished', added: 0, rejected: 2 }), draft);
  assert.equal(reduce(draft, { type: 'finished', added: 2, rejected: 0 }), blank);
  assert.equal(reduce(draft, { type: 'finished', added: 1, rejected: 1 }), blank);
  assert.equal(reduce(draft, { type: 'finished', added: 0, rejected: 0 }), blank);
});

test('rejections belong to the attempted content, not a newly selected, edited, or submitted file', () => {
  const d = select(blank, 1, 'Original.vpn');
  const reported = reduce(d, { type: 'report', lines: ['synthetic prior result'] });
  assert.deepEqual(reported.rejectedLines, ['synthetic prior result']);
  // Choosing nothing dispatches no selection; changing an optional group name does not change content.
  assert.deepEqual(reduce(reported, { type: 'name', value: 'Group' }).rejectedLines, reported.rejectedLines);
  for (const action of [{ type: 'select', id: 2 }, { type: 'text', value: 'corrected' }, { type: 'submitting' }]) {
    assert.deepEqual(reduce(reported, action).rejectedLines, []);
  }
});
