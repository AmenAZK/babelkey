import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const extDir = path.join(root, 'extension');
const distDir = path.join(root, 'dist');

fs.mkdirSync(distDir, { recursive: true });

function zipDirectory(sourceDir, outZip) {
  if (fs.existsSync(outZip)) fs.unlinkSync(outZip);
  if (process.platform === 'win32') {
    execFileSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `Compress-Archive -Path '${sourceDir}\\*' -DestinationPath '${outZip}' -CompressionLevel Optimal -Force`,
      ],
      { stdio: 'inherit' }
    );
  } else {
    execFileSync('zip', ['-r', '-q', outZip, '.'], { cwd: sourceDir, stdio: 'inherit' });
  }
  const stat = fs.statSync(outZip);
  console.log(`Packaged ${path.relative(root, outZip)} (${stat.size.toLocaleString()} bytes)`);
}

// 1. Chrome / Edge / Brave / Safari-source clean MV3 zip
const chromeZip = path.join(distDir, `babelkey-chrome-v${pkg.version}.zip`);
zipDirectory(extDir, chromeZip);

// 2. Firefox Desktop & Android MV3 zip (adds gecko settings + background.scripts compatibility)
const tmpStage = fs.mkdtempSync(path.join(os.tmpdir(), 'babelkey-ff-'));
try {
  fs.cpSync(extDir, tmpStage, { recursive: true });
  const manifestPath = path.join(tmpStage, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.background = {
    service_worker: 'background/service-worker.js',
    scripts: ['background/service-worker.js'],
  };
  manifest.browser_specific_settings = {
    gecko: {
      id: 'babelkey@babelkey.dev',
      strict_min_version: '109.0',
    },
    gecko_android: {
      strict_min_version: '120.0',
    },
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  const firefoxZip = path.join(distDir, `babelkey-firefox-v${pkg.version}.zip`);
  zipDirectory(tmpStage, firefoxZip);
} finally {
  fs.rmSync(tmpStage, { recursive: true, force: true });
}
