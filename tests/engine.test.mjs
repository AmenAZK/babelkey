import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../core/engine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const BabelKey = globalThis.BabelKey;

test('all 17 scripts contain strictly BMP, NFC-normalized, non-combining, non-control characters', () => {
  assert.equal(BabelKey.SCRIPTS.length, 17);
  let totalChars = 0;

  for (const script of BabelKey.SCRIPTS) {
    assert.ok(script.chars.length > 0, `Script ${script.id} should not be empty`);
    for (const ch of script.chars) {
      assert.equal(ch.length, 1, `Char ${ch} in ${script.id} must be BMP (1 UTF-16 code unit)`);
      assert.equal(ch, ch.normalize('NFC'), `Char ${ch} in ${script.id} must be NFC-stable`);
      assert.ok(!/[\p{C}\p{M}\p{Z}]/u.test(ch), `Char ${ch} in ${script.id} must not be control/combining/space`);
      totalChars++;
    }
  }

  assert.ok(totalChars > 32000, `Expected >32,000 total polyglot characters, got ${totalChars}`);
});

test('utf8ByteLength matches Node Buffer.byteLength across scripts', () => {
  const samples = [
    'Abc123!@#',
    'ЖяΩλعشאשԱֆ',
    '漢字한글あアअहกฮქჰሀለᎠᏴ',
    '٠١٢٣٤٥٦٧٨٩',
  ];
  for (const s of samples) {
    assert.equal(BabelKey.utf8ByteLength(s), Buffer.byteLength(s, 'utf8'));
  }
});

test('Polyglot Max reaches >=256 classical bits (>=128 Grover quantum bits) in 18 characters', () => {
  const res = BabelKey.generatePassword({ profile: 'polyglot_max', length: 18 });
  assert.equal(res.password.length, 18);
  assert.ok(res.analysis.classicalBits >= 256, `Expected >=256 bits, got ${res.analysis.classicalBits}`);
  assert.ok(res.analysis.quantumGroverBits >= 128, `Expected >=128 quantum bits, got ${res.analysis.quantumGroverBits}`);
  assert.equal(res.analysis.isNfcNormalized, true);
  assert.equal(res.analysis.securityTier.id, 'post_quantum');
});

test('Quantum ASCII Fallback generates strictly printable ASCII and reaches >=128 Grover quantum bits at 40 chars', () => {
  const res = BabelKey.generatePassword({ profile: 'quantum_ascii', length: 40 });
  assert.equal(res.password.length, 40);
  assert.match(res.password, /^[\x21-\x7E]+$/);
  assert.equal(res.analysis.utf8Bytes, 40);
  assert.equal(res.analysis.exceedsBcryptLimit, false);
  assert.ok(res.analysis.quantumGroverBits >= 128);
});

test('Bcrypt 72-byte ceiling enforcement never exceeds 72 UTF-8 bytes', () => {
  for (let i = 0; i < 30; i++) {
    const res = BabelKey.generatePassword({
      profile: 'polyglot_max',
      length: 40,
      maxBytes: 72,
    });
    assert.ok(res.analysis.utf8Bytes <= 72, `Exceeded 72 bytes: ${res.analysis.utf8Bytes}`);
    assert.equal(res.analysis.exceedsBcryptLimit, false);
  }
});

test('2-Byte Safe profile only emits 1-byte and 2-byte UTF-8 characters', () => {
  const res = BabelKey.generatePassword({ profile: 'bcrypt_safe_polyglot', length: 32 });
  for (const tok of res.analysis.tokens) {
    assert.ok(tok.utf8Bytes <= 2, `Unexpected ${tok.utf8Bytes}-byte char in 2-byte safe profile: ${tok.char}`);
  }
});

test('onlyEvenDigits option restricts ASCII digits script to even numbers', () => {
  const res = BabelKey.generatePassword({
    scripts: ['digits'],
    length: 32,
    onlyEvenDigits: true,
    requireAsciiBaseline: false,
  });
  assert.match(res.password, /^[02468]+$/);
});

test('generateAdaptive respects maxlength, minlength, and ASCII-only pattern attributes', () => {
  const shortUnicode = BabelKey.generateAdaptive({ maxLength: 16, minLength: 8 }, { profile: 'polyglot_max' });
  assert.equal(shortUnicode.password.length, 16);
  assert.ok(shortUnicode.analysis.quantumGroverBits >= 115);

  const strictBank = BabelKey.generateAdaptive(
    { maxLength: 64, minLength: 12, pattern: '[A-Za-z0-9!@#$%^&*]{12,64}' },
    { profile: 'polyglot_max' }
  );
  assert.equal(strictBank.profileId, 'quantum_ascii');
  assert.match(strictBank.password, /^[\x21-\x7E]+$/);
  assert.ok(strictBank.adaptationNotes.some((n) => n.includes('ASCII-only')));
});

test('randomInt produces unbiased samples within [0, max)', () => {
  const buckets = new Array(10).fill(0);
  const draws = 10000;
  for (let i = 0; i < draws; i++) {
    const n = BabelKey.randomInt(10);
    assert.ok(n >= 0 && n < 10);
    buckets[n]++;
  }
  for (const count of buckets) {
    assert.ok(count > 850 && count < 1150, `Suspicious bucket count: ${count}`);
  }
});

test('synced copies of core/engine.js and extension manifest/icons are intact', () => {
  const coreSrc = fs.readFileSync(path.join(root, 'core', 'engine.js'), 'utf8');
  const extSrc = fs.readFileSync(path.join(root, 'extension', 'lib', 'engine.js'), 'utf8');
  const webSrc = fs.readFileSync(path.join(root, 'web', 'lib', 'engine.js'), 'utf8');
  assert.equal(extSrc, coreSrc, 'extension/lib/engine.js is out of sync — run npm run sync');
  assert.equal(webSrc, coreSrc, 'web/lib/engine.js is out of sync — run npm run sync');

  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'extension', 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  for (const size of ['16', '32', '48', '128']) {
    const iconPath = path.join(root, 'extension', manifest.icons[size]);
    assert.ok(fs.existsSync(iconPath), `Missing icon ${iconPath}`);
    const header = fs.readFileSync(iconPath).subarray(0, 8);
    assert.deepEqual([...header], [137, 80, 78, 71, 13, 10, 26, 10], `${iconPath} must be a valid PNG`);
  }
});
