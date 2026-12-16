import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const ALLOWED_TOP_LEVEL_DIRS = new Set([
  '.git',
  '.github',
  'apps',
  'crates',
  'dist',
  'docs',
  'node_modules',
  'scripts',
  'skills',
  'target',
  'test-results',
  'tests'
]);

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'build',
  'test-results',
  '.gradle',
  'DerivedData'
]);

const C_STYLE_EXTS = new Set(['.rs', '.ts', '.tsx', '.js', '.mjs', '.css', '.swift', '.kt', '.c', '.h']);
const HASH_STYLE_EXTS = new Set(['.toml', '.yml', '.yaml', '.sh', '.py']);
const HTML_STYLE_EXTS = new Set(['.html', '.xml']);

function walkFiles(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(fullPath, out);
    } else {
      out.push(fullPath);
    }
  }
  return out;
}

function scanCStyleComments(text, ext) {
  const hits = [];
  let line = 1;
  let i = 0;
  let state = 'code';
  let rawHashes = 0;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1] ?? '';
    if (ch === '\n') {
      line += 1;
    }
    if (state === 'code') {
      if (ext === '.rs' && ch === 'r') {
        let j = i + 1;
        while (text[j] === '#') {
          j += 1;
        }
        if (text[j] === '"') {
          rawHashes = j - i - 1;
          state = 'raw_string';
          i = j + 1;
          continue;
        }
      }
      if (ch === '"') {
        state = 'double_string';
        i += 1;
        continue;
      }
      if (ch === '\'' && ext !== '.rs') {
        state = 'single_string';
        i += 1;
        continue;
      }
      if (ch === '\'' && ext === '.rs') {
        if (next === '\\') {
          i += 4;
          continue;
        }
        if (text[i + 2] === '\'') {
          i += 3;
          continue;
        }
      }
      if (ch === '`' && (ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.mjs')) {
        state = 'template_string';
        i += 1;
        continue;
      }
      if (ch === '/' && next === '/' && ext !== '.css') {
        hits.push(line);
        while (i < text.length && text[i] !== '\n') {
          i += 1;
        }
        continue;
      }
      if (ch === '/' && next === '*') {
        hits.push(line);
        i += 2;
        while (i < text.length - 1 && !(text[i] === '*' && text[i + 1] === '/')) {
          if (text[i] === '\n') {
            line += 1;
          }
          i += 1;
        }
        i += 2;
        continue;
      }
    } else if (state === 'double_string') {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        state = 'code';
      }
    } else if (state === 'single_string') {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '\'') {
        state = 'code';
      }
    } else if (state === 'template_string') {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '`') {
        state = 'code';
      }
    } else if (state === 'raw_string') {
      if (ch === '"') {
        let matched = true;
        for (let k = 0; k < rawHashes; k += 1) {
          if (text[i + 1 + k] !== '#') {
            matched = false;
            break;
          }
        }
        if (matched) {
          state = 'code';
          i += 1 + rawHashes;
          continue;
        }
      }
    }
    i += 1;
  }
  return hits;
}

function scanHashComments(text) {
  const hits = [];
  const lines = text.split('\n');
  lines.forEach((rawLine, index) => {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < rawLine.length; i += 1) {
      const ch = rawLine[i];
      if (ch === '\\' && inDouble) {
        i += 1;
        continue;
      }
      if (ch === '\'' && !inDouble) {
        inSingle = !inSingle;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
      } else if (ch === '#' && !inSingle && !inDouble) {
        if (index === 0 && i === 0 && rawLine.startsWith('#!')) {
          break;
        }
        hits.push(index + 1);
        break;
      }
    }
  });
  return hits;
}

function scanHtmlComments(text) {
  const hits = [];
  const lines = text.split('\n');
  lines.forEach((rawLine, index) => {
    if (rawLine.includes('<!--')) {
      hits.push(index + 1);
    }
  });
  return hits;
}

function checkDirectoryStructure() {
  const errors = [];
  const topEntries = fs.readdirSync(ROOT, { withFileTypes: true });
  for (const entry of topEntries) {
    if (entry.isDirectory() && !ALLOWED_TOP_LEVEL_DIRS.has(entry.name)) {
      errors.push(`Unexpected top-level directory: ${entry.name}`);
    }
  }
  const cratesDir = path.join(ROOT, 'crates');
  if (fs.existsSync(cratesDir)) {
    for (const entry of fs.readdirSync(cratesDir, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.name.startsWith('wire-pass-')) {
        errors.push(`Crate directory must use wire-pass- prefix: crates/${entry.name}`);
      }
    }
  }
  return errors;
}

function checkNoComments() {
  const errors = [];
  const files = walkFiles(ROOT);
  for (const fullPath of files) {
    const ext = path.extname(fullPath);
    const rel = path.relative(ROOT, fullPath);
    if (rel === 'package-lock.json' || rel === 'Cargo.lock') {
      continue;
    }
    const content = fs.readFileSync(fullPath, 'utf8');
    let hits = [];
    if (C_STYLE_EXTS.has(ext)) {
      hits = scanCStyleComments(content, ext);
    } else if (HASH_STYLE_EXTS.has(ext)) {
      hits = scanHashComments(content);
    } else if (HTML_STYLE_EXTS.has(ext)) {
      hits = scanHtmlComments(content);
    }
    if (hits.length > 0) {
      errors.push(`Forbidden comment(s) in ${rel} at line(s): ${hits.join(', ')}`);
    }
  }
  return errors;
}

function runCommand(cmd, args) {
  execFileSync(cmd, args, { cwd: ROOT, stdio: 'inherit' });
}

const structureErrors = checkDirectoryStructure();
const commentErrors = checkNoComments();
const allErrors = [...structureErrors, ...commentErrors];

if (allErrors.length > 0) {
  for (const err of allErrors) {
    process.stderr.write(`LINT ERROR: ${err}\n`);
  }
  process.exit(1);
}

if (fs.existsSync(path.join(ROOT, 'crates', 'wire-pass-core', 'Cargo.toml'))) {
  runCommand('cargo', ['fmt', '--all', '--', '--check']);
  runCommand('cargo', ['clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']);
}

if (fs.existsSync(path.join(ROOT, 'node_modules', '.bin', 'eslint'))) {
  runCommand('npx', ['eslint', '.']);
}

process.stdout.write('ALL LINT GATES PASSED\n');
