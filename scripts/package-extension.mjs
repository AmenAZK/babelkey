import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const extDir = path.join(root, 'extension');
const distDir = path.join(root, 'dist');
const outZip = path.join(distDir, `babelkey-extension-v${pkg.version}.zip`);

fs.mkdirSync(distDir, { recursive: true });
if (fs.existsSync(outZip)) {
  fs.unlinkSync(outZip);
}

if (process.platform === 'win32') {
  execFileSync(
    'powershell',
    [
      '-NoProfile',
      '-Command',
      `Compress-Archive -Path '${extDir}\\*' -DestinationPath '${outZip}' -CompressionLevel Optimal -Force`,
    ],
    { stdio: 'inherit' }
  );
} else {
  execFileSync('zip', ['-r', '-q', outZip, '.'], { cwd: extDir, stdio: 'inherit' });
}

const stat = fs.statSync(outZip);
console.log(`Packaged Chrome Web Store zip: ${path.relative(root, outZip)} (${stat.size.toLocaleString()} bytes)`);
