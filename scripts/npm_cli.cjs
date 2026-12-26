#!/usr/bin/env node
'use strict';
// This launcher has no installation lifecycle hooks. Resolve only a trusted
// absolute interpreter or uv executable, never the project's node_modules/.bin.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');
const {pathToFileURL} = require('node:url');

// -I -S keeps the working directory, PYTHONPATH, .pth and sitecustomize out of
// startup. Append only the selected environment's packages after verification.
const bootstrap = String.raw`
import hashlib, io, re, sys, zipfile
from importlib.machinery import SourceFileLoader
from importlib.util import spec_from_file_location
from pathlib import Path

def verify(wheel, digest, version):
    if sys.implementation.name != 'cpython' or not (3, 10) <= sys.version_info[:2] <= (3, 12):
        raise ValueError
    prefix = Path(sys.executable).parent.parent
    site = prefix / ('Lib' if sys.platform == 'win32' else 'lib/python%d.%d' % sys.version_info[:2]) / 'site-packages'
    raw = Path(wheel).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest or not (prefix / 'pyvenv.cfg').is_file():
        raise ValueError
    metadata = 'depreach-' + version + '.dist-info/METADATA'
    required = {'depreach.py', 'scripts/__init__.py', metadata}
    # A local wheel must not inherit a release's default Action revision.
    pin = 'scripts/action_commit.json'
    try:
        (site / pin).lstat()
    except FileNotFoundError:
        pass
    else:
        required.add(pin)
    sources = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for member in archive.infolist():
            name = member.filename
            if name not in required and not re.fullmatch(r'scripts/[A-Za-z0-9._-]+\.(?:py|json|cjs|go|cs|csproj\.in|gradle)', name):
                continue
            path = site / name
            if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size != member.file_size:
                raise ValueError
            data = archive.read(member)
            if data != path.read_bytes():
                raise ValueError
            required.discard(name)
            if name.endswith('.py'):
                module = name[:-3].replace('/', '.').removesuffix('.__init__')
                sources[module] = (str(path), data)
    if required:
        raise ValueError
    sys.prefix = sys.exec_prefix = str(prefix)
    sys.path.append(str(site))
    return sources

# Use the verified bytes even when old bytecode or other packages share scripts/.
class Verified(SourceFileLoader):
    def get_code(self, fullname):
        return compile(sources[fullname][1], self.path, 'exec')

    @staticmethod
    def find_spec(fullname, path=None, target=None):
        if fullname in sources:
            file = sources[fullname][0]
            return spec_from_file_location(fullname, file, loader=Verified(fullname, file))
        if fullname.startswith('scripts.'):
            raise ModuleNotFoundError

try:
    sources = verify(*sys.argv[1:4])
    sys.argv[:4] = ['depreach']
    sys.meta_path.insert(0, Verified)
    import depreach
except Exception:
    print('DEPREACH_PYTHON requires a trusted CPython 3.10-3.12 venv with this exact wheel and its dependencies.',
          file=sys.stderr)
    sys.exit(4)
sys.exit(depreach.main())
`;

function trustedPaths() {
  const cwd = fs.realpathSync(process.cwd());
  const outsideProject = file => {
    const rel = path.relative(cwd, file);
    return (rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) &&
           !file.split(/[\\/]/).some(p => p.toLowerCase() === 'node_modules');
  };
  const dirs = [];
  for (const value of (process.env.PATH || '').split(path.delimiter)) {
    if (!path.isAbsolute(value)) continue;
    try {
      const dir = fs.realpathSync(value);
      if (outsideProject(dir)) dirs.push(dir);
    } catch { /* Skip inaccessible entries. */ }
  }
  if (Object.hasOwn(process.env, 'DEPREACH_PYTHON')) {
    try {
      const value = process.env.DEPREACH_PYTHON;
      const windows = process.platform === 'win32';
      const python = windows ? /^python\.exe$/i : /^python(?:3(?:\.\d+)?)?$/;
      if (!path.isAbsolute(value) || (windows && !/^[A-Za-z]:[\\/]/.test(value)) ||
          value.split(/[\\/]/).includes('..') || !outsideProject(value) || !python.test(path.basename(value))) {
        throw new Error();
      }
      // Resolve the directory but preserve the venv's interpreter symlink.
      const dir = fs.realpathSync(path.dirname(value));
      const file = path.join(dir, path.basename(value));
      const real = fs.realpathSync(file);
      if (!outsideProject(dir) || !outsideProject(real) || !python.test(path.basename(real)) ||
          !fs.statSync(real).isFile() || !fs.lstatSync(path.join(dir, '..', 'pyvenv.cfg')).isFile()) {
        throw new Error();
      }
      fs.accessSync(file, fs.constants.X_OK);
      return {file, dirs, installed: true};
    } catch {
      throw new Error('Set DEPREACH_PYTHON to the absolute path of a trusted venv Python outside the project.');
    }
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
  const {file, dirs, installed} = trustedPaths();
  let command;
  if (installed) {
    command = ['-I', '-B', '-S', '-c', bootstrap, wheel, manifest.sha256, manifest.version, ...args];
  } else {
    const reviewed = name => args[0] === 'ci' && args.some(arg =>
      arg === '--' + name + '-reviewed-targets' || arg.startsWith('--' + name + '-reviewed-targets='));
    const language = ['npm', 'rust', 'php', 'ruby'].find(reviewed);
    const extra = language === 'npm' ? 'node' : language;
    const requirement = extra ? 'depreach[' + extra + '] @ ' + pathToFileURL(wheel).href : wheel;
    const options = ['tool', 'run', '--isolated', '--no-build', '--no-python-downloads', '--no-config',
                     '--no-env-file', '--python', '3.11', '--from', requirement];
    if (offline) options.push('--offline');
    else console.error('DepReach uses uv to resolve Python dependencies. Use --offline with a populated cache.');
    command = [...options, 'depreach', ...args];
  }
  const env = {...process.env, PYTHONSAFEPATH: '1'};
  for (const name of Object.keys(env)) {
    if (/^(PATH|DEPREACH_PYTHON|PYTHONPATH|PYTHONHOME|VIRTUAL_ENV|CONDA_PREFIX|UV_PROJECT|UV_CONFIG_FILE|UV_ENV_FILE)$/i.test(name)) {
      delete env[name];
    }
  }
  env.PATH = dirs.join(path.delimiter);
  const child = spawnSync(file, command, {env, stdio: 'inherit', shell: false});
  if (child.error || child.signal) throw new Error('DepReach execution failed.');
  return child.status;
}

try { process.exitCode = run(); }
catch (error) {
  console.error(error.message);
  process.exitCode = 4;
}
