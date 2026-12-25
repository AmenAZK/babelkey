import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const source = path.join(root, 'core', 'engine.js');
const targets = [
  path.join(root, 'extension', 'lib', 'engine.js'),
  path.join(root, 'web', 'lib', 'engine.js'),
];

const content = fs.readFileSync(source, 'utf8');
for (const target of targets) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content, 'utf8');
  console.log(`Synced ${path.relative(root, source)} -> ${path.relative(root, target)}`);
}
