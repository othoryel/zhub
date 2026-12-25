import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import ts from 'typescript';

// Unlike the preview backend, Tauri dispatches command and argument names literally.
// Inspect real static invoke call sites without loading the app or starting a service.
const ui = fileURLToPath(new URL('../src/', import.meta.url));
const rustDir = fileURLToPath(new URL('../../src-tauri/src/', import.meta.url));
const rust = readdirSync(rustDir)
  .filter(name => name.endsWith('.rs'))
  .map(name => readFileSync(join(rustDir, name), 'utf8'))
  .join('\n');
const read = (file) => readFileSync(file, 'utf8');
function* sourceFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const file = join(dir, entry.name);
    if (entry.isDirectory()) yield* sourceFiles(file);
    else if (/\.tsx?$/.test(entry.name)) yield file;
  }
}
function rustContracts(source) {
  const handlers = source.match(/tauri::generate_handler!\[([^\]]+)\]/)?.[1];
  assert.ok(handlers, 'could not find the Tauri command registry');
  const registry = new Set(handlers.split(',').map(s => s.trim()).filter(Boolean));
  const result = new Map();
  const fn = /#\[tauri::command(?:\(([^\]]*)\))?\]\s*(?:#\[[^\]]+\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)\s*\(([^)]*)\)\s*(?:->|\{)/g;
  for (const [, attr, name, args] of source.matchAll(fn)) {
    const parameters = new Map();
    for (const [, key, type] of args.matchAll(/(?:^|,)\s*([a-z_]\w*)\s*:\s*([^,>]+)/g)) {
      if (/\b(?:State|AppHandle|WebviewWindow|Window)\b/.test(type)) continue;
      const used = attr?.includes('"snake_case"') ? key : key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
      parameters.set(used, !type.startsWith('Option<'));
    }
    result.set(name, parameters);
  }
  for (const name of registry) assert.ok(result.has(name), 'could not read command signature: ' + name);
  return { registry, signatures: result };
}
function inspect(file) {
  const source = ts.createSourceFile(file, read(file), ts.ScriptTarget.Latest, true,
    file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const names = new Set(), calls = [];
  for (const stmt of source.statements) {
    if (!ts.isImportDeclaration(stmt) || stmt.moduleSpecifier.text !== '@tauri-apps/api/core') continue;
    const binds = stmt.importClause?.namedBindings;
    if (binds && ts.isNamedImports(binds)) for (const b of binds.elements) {
      if ((b.propertyName || b.name).text === 'invoke') names.add(b.name.text);
    }
  }
  function visit(n) {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && names.has(n.expression.text)) {
      const [cmd, payload] = n.arguments;
      const where = file + ':' + (source.getLineAndCharacterOfPosition(n.getStart(source)).line + 1);
      assert.ok(cmd && ts.isStringLiteralLike(cmd), 'manually verify a dynamic command at ' + where);
      assert.ok(!payload || ts.isObjectLiteralExpression(payload), 'manually verify dynamic arguments at ' + where);
      const keys = (payload?.properties || []).map(p => {
        assert.ok(p.name && (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)), 'manually verify computed arguments at ' + where);
        return p.name.text;
      });
      calls.push({ command: cmd.text, keys, where });
    }
    ts.forEachChild(n, visit);
  }
  visit(source);
  return calls;
}
function validate(spec, command, keys) {
  if (!spec.registry.has(command)) return 'unregistered command: ' + command;
  const signature = spec.signatures.get(command);
  for (const key of keys) if (!signature.has(key)) return 'unknown argument: ' + key;
  for (const [key, required] of signature) if (required && !keys.includes(key)) return 'missing argument: ' + key;
  return undefined;
}
test('Tauri UI calls reference registered commands and use the native argument spelling', () => {
  const spec = rustContracts(rust);
  const calls = [...sourceFiles(ui)].flatMap(inspect);
  assert.ok(calls.length > 0, 'no static Tauri invoke calls found');
  for (const { command, keys, where } of calls) assert.equal(validate(spec, command, keys), undefined, where + ' ' + command);
});
test('native contract check handles required, optional, and snake_case arguments', () => {
  const sample = 'tauri::generate_handler![choose]\n#[tauri::command(rename_all = "snake_case")]\nasync fn choose(state: State<Manager>, group_key: String, alias: Option<String>) {}';
  const spec = rustContracts(sample);
  assert.equal(validate(spec, 'choose', ['group_key']), undefined);
  assert.equal(validate(spec, 'choose', ['groupKey']), 'unknown argument: groupKey');
  assert.equal(validate(spec, 'choose', []), 'missing argument: group_key');
  assert.equal(validate(spec, 'absent', []), 'unregistered command: absent');
});
test('save_zapret_config return type matches Rust AppState contract', () => {
  const rustMatch = rust.match(/fn\s+save_zapret_config\b[\s\S]*?->\s*Result<([^,>]+)/);
  assert.ok(rustMatch, 'could not locate save_zapret_config return type in Rust');
  assert.equal(rustMatch[1].trim(), 'AppState');
  const coreApi = read(join(ui, 'api/coreApi.ts'));
  assert.match(coreApi, /invoke<AppState>\('save_zapret_config'/);
});
