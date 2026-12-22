'use strict';

// First phase of the isolated Node checker. Only the pinned package manager
// runs here. No checkout code or package lifecycle hooks are needed.
const {spawn, spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const CLI = 'sha512-XN6SW08HX3Jetx+64YpC/+eEUkeJ8ZthxzHLhyHsKKruFg4BqNWvT+2ypCzb8wDv4j2zVrDUoXtNY+EfirfJVg==';
const MIB = 1024 * 1024;
const NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const VERSION = /^(?:0|[1-9][0-9]{0,15})(?:\.(?:0|[1-9][0-9]{0,15})){2}$/;
const CONFIG = /^(?:node_modules|\.npmrc|\.pnpmrc|\.?pnpmfile\..+|pnpm-workspace\..+|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?|pnpm-lock\.yml)$/i;

function ensure(value) {
  if (!value) throw new Error('incomplete pnpm verification');
}

function read(file, limit) {
  const info = fs.lstatSync(file);
  ensure(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= limit);
  const data = fs.readFileSync(file, {flag: fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW});
  ensure(data.length === info.size);
  return data;
}

const sha = data => createHash('sha256').update(data).digest('hex');
const sri = data => 'sha512-' + createHash('sha512').update(data).digest('base64');
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const json = raw => JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(raw));
const sameKeys = (a, b) => object(a) && object(b) && Object.keys(a).length === Object.keys(b).length
  && Object.keys(a).every(k => Object.hasOwn(b, k));

function inputs(root, source, expected) {
  for (const dir of [root, source]) ensure(fs.lstatSync(dir).isDirectory());
  for (const entry of fs.readdirSync(root, {withFileTypes: true})) {
    ensure(!entry.isSymbolicLink() && !CONFIG.test(entry.name));
  }
  const raw = read(path.join(source, 'registry.json'), MIB);
  ensure(sha(raw) === expected);
  const registry = json(raw);
  const manifest = read(path.join(root, 'package.json'), MIB);
  const lock = read(path.join(root, 'pnpm-lock.yaml'), 16 * MIB);
  ensure(sha(manifest) === registry.manifest_sha256 && sha(lock) === registry.lock_sha256);
  const pkg = json(manifest);
  ensure(object(pkg) && (!Object.hasOwn(pkg, 'packageManager') || pkg.packageManager === 'pnpm@11.25.0')
    && !['pnpm', 'workspaces', 'devEngines'].some(k => Object.hasOwn(pkg, k)));
  ensure(object(pkg.scripts ?? {}) && Object.keys(pkg.scripts ?? {}).every(k => ['test', 'test:unit'].includes(k)));
  ensure(sameKeys(registry.roots, {...pkg.dependencies, ...pkg.devDependencies}));
  const rows = new Map();
  ensure(Array.isArray(registry.packages) && registry.packages.length > 0 && registry.packages.length <= 63);
  let bytes = 0;
  for (const row of registry.packages) {
    const {name, version, file, children, dependencies} = row;
    ensure(typeof name === 'string' && name.length <= 214 && NAME.test(name)
      && name.split('/').every(part => !['node_modules', 'package.json', 'constructor', 'prototype'].includes(part))
      && typeof version === 'string' && VERSION.test(version) && sameKeys(children, dependencies)
      && Object.values(dependencies).every(spec => typeof spec === 'string' && spec.length <= 512)
      && typeof file === 'string' && /^[a-f0-9]{64}\.tgz$/.test(file));
    const key = name + '@' + version;
    ensure(!rows.has(key));
    const archive = read(path.join(source, file), Math.min(32 * MIB, 128 * MIB - bytes));
    bytes += archive.length;
    ensure(sri(archive) === row.integrity);
    rows.set(key, {...row, archive});
  }
  let edges = 0;
  for (const links of [registry.roots, ...registry.packages.map(row => row.children)]) {
    for (const [name, version] of Object.entries(links)) {
      ensure(++edges <= 512 && typeof version === 'string' && VERSION.test(version) && rows.has(name + '@' + version));
    }
  }
  return {manifest, lock, bytes, rows, roots: registry.roots};
}

async function withRegistry(rows, operation) {
  const host = '127.0.0.1';
  const responses = new Map(), served = new Set();
  const server = http.createServer({maxHeaderSize: 16384}, (request, response) => {
    const record = responses.get(request.url);
    if (!record || request.method !== 'GET' || request.headers.host !== authority
        || request.socket.remoteAddress !== host) {
      response.writeHead(404).end();
      return;
    }
    if (record.tar) served.add(request.url);
    response.writeHead(200, {'Content-Type': record.tar ? 'application/octet-stream' : 'application/json',
      'Content-Length': record.data.length});
    response.end(record.data);
  });
  server.maxConnections = 32;
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, host, resolve));
  const authority = host + ':' + server.address().port;
  const registry = 'http://' + authority;
  try {
    // Routes are constructed from checked identities. Never map a URL to a disk path.
    const packages = new Map();
    for (const {name, version, dependencies, integrity, archive} of rows.values()) {
      const url = '/' + name + '/-/' + name.split('/').at(-1) + '-' + version + '.tgz';
      responses.set(url, {tar: true, data: archive});
      if (!packages.has(name)) packages.set(name, {name, versions: {}});
      packages.get(name).versions[version] = {name, version, dependencies, dist: {integrity, tarball: registry + url}};
    }
    for (const [name, data] of packages) {
      const body = Buffer.from(JSON.stringify(data));
      for (const encoding of ['/', '%2f', '%2F']) responses.set('/' + name.replace('/', encoding), {data: body});
    }
    await operation(registry + '/');
    ensure(served.size === rows.size);
  } finally {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
}

function checkTree(root, model) {
  const base = path.join(root, 'node_modules');
  ensure(fs.lstatSync(base).isDirectory());
  const inside = value => value.startsWith(base + path.sep);
  const targets = new Set();
  let count = 0;
  function walk(dir, depth) {
    ensure(depth <= 64);
    for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
      ensure(++count <= 50000);
      const file = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        const target = fs.realpathSync(file);
        ensure(inside(path.resolve(dir, fs.readlinkSync(file))) && inside(target));
        targets.add(target);
      } else if (entry.isDirectory()) walk(file, depth + 1);
      else ensure(entry.isFile());
    }
  }
  walk(base, 0);
  // pnpm's isolated linker puts each dependency beside its owning package in
  // that owner's virtual node_modules. Follow every edge, including shared leaves.
  const visited = new Map();
  function visit(parent, children) {
    for (const [name, version] of Object.entries(children)) {
      const key = name + '@' + version, row = model.rows.get(key);
      const link = path.join(parent, name);
      ensure(row && fs.lstatSync(link).isSymbolicLink());
      const target = fs.realpathSync(link);
      const siblings = path.resolve(target, ...name.split('/').map(() => '..'));
      ensure(inside(siblings) && path.basename(siblings) === 'node_modules'
        && target === path.join(siblings, name) && !fs.existsSync(path.join(target, 'node_modules')));
      if (visited.has(key)) {
        ensure(visited.get(key) === target);
        continue;
      }
      const pkg = json(read(path.join(target, 'package.json'), MIB));
      ensure(pkg.name === name && pkg.version === version && sameKeys(pkg.dependencies ?? {}, row.dependencies)
        && Object.entries(row.dependencies).every(([child, spec]) => pkg.dependencies[child] === spec));
      visited.set(key, target);
      targets.delete(target);
      visit(siblings, row.children);
    }
  }
  visit(base, model.roots);
  ensure(visited.size === model.rows.size && targets.size === 0);
}

function environment(home) {
  const proxy = 'http://127.0.0.1:9';
  return {
    HOME: home, USERPROFILE: home, PATH: path.dirname(process.execPath), CI: 'true',
    TMPDIR: home, TEMP: home, TMP: home, APPDATA: home, LOCALAPPDATA: home,
    XDG_CACHE_HOME: home, XDG_CONFIG_HOME: home, XDG_DATA_HOME: home, XDG_STATE_HOME: home,
    PNPM_HOME: home, COREPACK_HOME: home, COREPACK_ENABLE_NETWORK: '0',
    npm_config_userconfig: path.join(home, 'empty.npmrc'), npm_config_globalconfig: path.join(home, 'global.npmrc'),
    pnpm_config_pm_on_fail: 'ignore', npm_config_update_notifier: 'false', pnpm_config_update_notifier: 'false',
    HTTP_PROXY: proxy, HTTPS_PROXY: proxy, NO_PROXY: '127.0.0.1',
    ...(process.platform === 'win32' ? {SystemRoot: process.env.SystemRoot} : {}),
  };
}

async function install(root, source, tmp, expected, tar) {
  const model = inputs(root, source, expected);
  const tool = read(path.join(source, 'pnpm.tgz'), Math.min(32 * MIB, 128 * MIB - model.bytes));
  ensure(sri(tool) === CLI);
  const home = fs.mkdtempSync(path.join(tmp, 'depreach-'));
  const env = environment(home);
  // Extract the very same verified CLI bytes. No application archive goes to tar.
  const unpack = spawnSync(tar, ['xzf', '-'], {input: tool, cwd: home, timeout: 30000,
    env: {...env, PATH: '/usr/bin:/bin'}, stdio: ['pipe', 'ignore', 'ignore']});
  ensure(unpack.status === 0);
  const cli = path.join(home, 'package/bin/pnpm.mjs');
  const clean = path.join(home, 'project');
  fs.mkdirSync(clean);
  fs.writeFileSync(path.join(clean, 'package.json'), model.manifest, {flag: 'wx'});
  fs.writeFileSync(path.join(clean, 'pnpm-lock.yaml'), model.lock, {flag: 'wx'});
  const modules = path.join(root, 'node_modules');
  await withRegistry(model.rows, async registry => {
    const args = [cli, 'install', '--frozen-lockfile', '--ignore-scripts', '--ignore-workspace', '--ignore-pnpmfile',
      '--fetch-retries=0', '--config.package-import-method=copy', '--store-dir', path.join(home, 'store'),
      '--modules-dir', modules, '--virtual-store-dir', path.join(modules, '.pnpm'), '--registry=' + registry];
    const result = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, args, {cwd: clean, stdio: 'ignore', windowsHide: true,
        env: {...env, npm_config_registry: registry, pnpm_config_registry: registry}});
      child.once('error', reject).once('close', resolve);
    });
    ensure(result === 0);
  });
  for (const dir of [root, clean]) {
    ensure(read(path.join(dir, 'package.json'), MIB).equals(model.manifest)
      && read(path.join(dir, 'pnpm-lock.yaml'), 16 * MIB).equals(model.lock));
  }
  checkTree(root, model);
}

async function main() {
  ensure(process.platform === 'linux' && process.arch === 'x64' && process.versions.node === '24.22.3'
    && process.report.getReport().header.glibcVersionRuntime && process.getuid() === 65534 && process.geteuid() === 65534
    && process.execPath === '/usr/local/bin/node' && __filename === '/checker/pnpm.cjs' && process.cwd() === '/work'
    && process.argv.length === 2 && process.execArgv.length === 0 && !process.env.NODE_OPTIONS && !process.env.NODE_PATH);
  await install('/work', '/modules', '/tmp', process.env.DEPREACH_PNPM_REGISTRY_SHA256, '/usr/bin/tar');
}

if (require.main === module) {
  process.exitCode = 1;
  main().then(() => { process.exitCode = 0; }).catch(() => { process.exitCode = 1; });
} else {
  module.exports = {inputs, checkTree, withRegistry, install};
}
