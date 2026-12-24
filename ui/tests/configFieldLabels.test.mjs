import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import ts from 'typescript';

// Config is fetched after mount, so a plain SSR render only sees the loading screen.
// Check the actual TSX pairs in CI; the real Windows accessibility tree is also smoke-tested.
const source = ts.createSourceFile('ZapretConfigPage.tsx',
  readFileSync(new URL('../src/pages/ZapretConfigPage.tsx', import.meta.url), 'utf8'),
  ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
const attr = (node, name) => node.attributes.properties.find(
  item => ts.isJsxAttribute(item) && item.name.getText(source) === name)?.initializer?.getText(source);
const pairs = new Map();
function inspect(node) {
  if (ts.isJsxElement(node)) {
    const label = node.children.find(child => ts.isJsxElement(child) && child.openingElement.tagName.getText(source) === 'label');
    const input = node.children.find(child => ts.isJsxSelfClosingElement(child) && child.tagName.getText(source) === 'input');
    if (label && input) pairs.set(attr(input, 'value'), [label.openingElement, input]);
  }
  ts.forEachChild(node, inspect);
}
inspect(source);
for (const value of ['{config.nfqws_ports_tcp}', '{config.nfqws_ports_udp}', '{config[field]}', "{rule.ttl ?? ''}"]) {
  test('visible config caption is bound to the input for ' + value, () => {
    const pair = pairs.get(value);
    assert.ok(pair, 'caption/input missing');
    const [label, input] = pair;
    const target = attr(label, 'htmlFor');
    assert.ok(target, 'caption is not associated with its control');
    assert.equal(attr(input, 'id'), target);
  });
}
