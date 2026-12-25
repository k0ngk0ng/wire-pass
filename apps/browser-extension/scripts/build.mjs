import esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'src');
const PUBLIC = path.join(ROOT, 'public');
const DIST = path.join(ROOT, 'dist');
const TARGETS = [
  { name: 'chrome', manifest: 'manifest.chrome.json' },
  { name: 'edge', manifest: 'manifest.chrome.json' },
  { name: 'firefox', manifest: 'manifest.firefox.json' },
  { name: 'safari', manifest: 'manifest.safari.json' }
];

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(DIST, 'lib'), { recursive: true });

await esbuild.build({
  entryPoints: [path.join(SRC, 'core.ts')],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  outfile: path.join(DIST, 'lib', 'core.js')
});

for (const target of TARGETS) {
  const outDir = path.join(DIST, target.name);
  fs.mkdirSync(outDir, { recursive: true });

  await esbuild.build({
    entryPoints: [path.join(SRC, 'background.ts'), path.join(SRC, 'popup.ts')],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    outdir: outDir
  });

  await esbuild.build({
    entryPoints: [path.join(SRC, 'content.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    outfile: path.join(outDir, 'content.js')
  });

  fs.copyFileSync(
    path.join(ROOT, 'manifests', target.manifest),
    path.join(outDir, 'manifest.json')
  );
  for (const asset of fs.readdirSync(PUBLIC)) {
    fs.copyFileSync(path.join(PUBLIC, asset), path.join(outDir, asset));
  }
}

process.stdout.write('Built browser extensions for chrome, edge, firefox, safari\n');
