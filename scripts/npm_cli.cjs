#!/usr/bin/env node
'use strict';
// This launcher has no installation lifecycle hooks. Resolve only a trusted
// absolute uv executable, never the scanned project's node_modules/.bin.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');
const {pathToFileURL} = require('node:url');

function trustedPaths() {
  const cwd = fs.realpathSync(process.cwd());
  const outsideProject = file => {
    const rel = path.relative(cwd, file);
    return (rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) &&
           !file.split(path.sep).some(p => p.toLowerCase() === 'node_modules');
  };
  const dirs = [];
  for (const value of (process.env.PATH || '').split(path.delimiter)) {
    if (!path.isAbsolute(value)) continue;
    try {
      const dir = fs.realpathSync(value);
      if (outsideProject(dir)) dirs.push(dir);
    } catch { /* Skip inaccessible entries. */ }
  }
  const name = process.platform === 'win32' ? 'uv.exe' : 'uv';
  for (const dir of dirs) {
    try {
      const file = fs.realpathSync(path.join(dir, name));
      if (!outsideProject(file)) continue;
      if (path.basename(file).toLowerCase() !== name || !fs.statSync(file).isFile()) continue;
      fs.accessSync(file, fs.constants.X_OK);
      return {file, dirs};
    } catch { /* Continue with the next absolute PATH entry. */ }
  }
  throw new Error('Install uv and Python 3.11 outside the project before using the npm preview.');
}

function run() {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8')).depreach;
  const n = '(?:0|[1-9][0-9]*)';
  const pattern = new RegExp('^depreach-' + n + '\\.' + n + '\\.' + n +
    '(?:\\.post' + n + ')?(?:\\.dev' + n + ')?-py3-none-any\\.whl$');
  if (!pattern.test(manifest.wheel) || manifest.wheel !== 'depreach-' + manifest.version + '-py3-none-any.whl') {
    throw new Error('Invalid DepReach wheel name.');
  }
  const wheel = path.join(__dirname, manifest.wheel);
  if (!fs.lstatSync(wheel).isFile() ||
      crypto.createHash('sha256').update(fs.readFileSync(wheel)).digest('hex') !== manifest.sha256) {
    throw new Error('Bundled DepReach wheel checksum mismatch.');
  }
  const args = process.argv.slice(2);
  if (!args.length || args[0] === '--offline') args.unshift('ci');
  const offline = args.includes('--offline') || process.env.UV_OFFLINE === '1';
  if (offline && ['ci', 'watch'].includes(args[0]) && !args.includes('--offline')) args.push('--offline');
  const analysis = args[0] === 'ci' && args.some(arg => arg === '--npm-reviewed-targets'
    || arg.startsWith('--npm-reviewed-targets='));
  const requirement = analysis ? 'depreach[node] @ ' + pathToFileURL(wheel).href : wheel;
  const options = ['tool', 'run', '--isolated', '--no-build', '--no-python-downloads', '--no-config',
                   '--no-env-file', '--python', '3.11', '--from', requirement];
  if (offline) options.push('--offline');
  else console.error('DepReach uses uv to resolve Python dependencies. Use --offline with a populated cache.');
  const {file, dirs} = trustedPaths();
  const env = {...process.env, PYTHONSAFEPATH: '1'};
  for (const name of Object.keys(env)) {
    if (/^(PATH|PYTHONPATH|PYTHONHOME|VIRTUAL_ENV|CONDA_PREFIX|UV_PROJECT|UV_CONFIG_FILE|UV_ENV_FILE)$/i.test(name)) {
      delete env[name];
    }
  }
  env.PATH = dirs.join(path.delimiter);
  const child = spawnSync(file, [...options, 'depreach', ...args], {env, stdio: 'inherit', shell: false});
  if (child.error || child.signal) throw new Error('DepReach execution failed.');
  return child.status;
}

try { process.exitCode = run(); }
catch (error) {
  console.error(error.message);
  process.exitCode = 4;
}
