'use strict';

// Standalone checker mounted read-only in the pinned, offline Node container.
// Only node:test children load the project. Its package scripts are never run.
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {run} = require('node:test');

function ensure(condition) {
  if (!condition) throw new Error('incomplete test run');
}

function discover(root) {
  const manifest = path.join(root, 'package.json');
  const info = fs.lstatSync(manifest);
  ensure(info.isFile() && info.nlink === 1 && info.size <= 1024 * 1024);
  const pkg = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(fs.readFileSync(manifest)));
  ensure(pkg && typeof pkg === 'object' && !Array.isArray(pkg));
  ensure(!Object.hasOwn(pkg, 'type') || ['commonjs', 'module'].includes(pkg.type));

  const files = [];
  let entries = 0;
  function visit(dir, depth, inTestDir) {
    ensure(depth <= 48);
    for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
      ensure(++entries <= 25000 && !entry.isSymbolicLink());
      if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(file, depth + 1, inTestDir || entry.name === 'test');
      } else {
        ensure(entry.isFile());
        // Node 24 discovers both JavaScript and natively stripped TypeScript.
        const ext = path.extname(entry.name);
        if (!['.js', '.cjs', '.mjs', '.ts', '.cts', '.mts'].includes(ext)) continue;
        const stem = entry.name.slice(0, -ext.length);
        if (!inTestDir && stem !== 'test' && !stem.startsWith('test-') && !/[._-]test$/.test(stem)) continue;
        ensure(files.length < 512 && fs.lstatSync(file).nlink === 1);
        files.push(file);
      }
    }
  }
  visit(root, 0, false);
  ensure(files.length > 0);
  return files.sort();
}

function checkSummary({success, counts}, {tests, suites, topLevel}) {
  ensure(success === true && tests > 0 && counts.tests === tests && counts.passed === tests
    && counts.topLevel === topLevel && counts.suites === suites && counts.failed === 0
    && counts.cancelled === 0 && counts.skipped === 0 && counts.todo === 0);
}

async function check(root) {
  ensure(process.versions.node === '24.22.3' && root === process.cwd());
  const files = discover(root);
  const states = new Map(files.map(file => [file, {
    relative: path.relative(root, file).split(path.sep).join('/'),
    nodes: new Map(), tests: 0, suites: 0, topLevel: 0, done: false,
  }]));
  const totals = {tests: 0, suites: 0, topLevel: 0};
  const names = new Set();
  const passed = [];
  let bytes = 0;
  let complete = false;
  let failed = false;

  function record({type, data}) {
    if (type === 'test:fail' || type === 'test:complete' && data.details.passed !== true) {
      failed = true;
      return;
    }
    // Discard all project stdout, stderr, diagnostics and timing information.
    if (!['test:start', 'test:pass', 'test:summary'].includes(type)) return;
    ensure(!complete);
    if (type === 'test:summary' && data.entryFile === undefined) {
      ensure(data.file === undefined && [...states.values()].every(s => s.done));
      checkSummary(data, totals);
      complete = true;
      return;
    }
    // Node reports a synthetic file-level pass when a process exits zero
    // without registering tests. It has no entryFile or per-file summary.
    const state = states.get(data.entryFile);
    ensure(state && !state.done && data.file === data.entryFile);
    if (type === 'test:summary') {
      ensure(state.nodes.size === state.tests + state.suites);
      checkSummary(data, state);
      for (const key of Object.keys(totals)) totals[key] += state[key];
      state.done = true;
      state.nodes.clear();
      return;
    }
    ensure(data.skip === undefined && data.todo === undefined);
    const {testId, parentId, nesting, name} = data;
    const nodes = state.nodes;
    if (type === 'test:start') {
      ensure(Number.isSafeInteger(testId) && testId > 0 && !nodes.has(testId));
      ensure(typeof name === 'string' && name.trim() && name.length <= 1024);
      const parent = nodes.get(parentId);
      if (parentId === 0) {
        ensure(nesting === 0);
        state.topLevel++;
      } else {
        ensure(parent && !parent.done && nesting === parent.nesting + 1 && nesting <= 64);
        parent.hasChildren = true;
      }
      const parts = [...(parent?.parts ?? [state.relative]), name];
      const id = JSON.stringify(parts);
      bytes += Buffer.byteLength(id);
      ensure(bytes <= 8 * 1024 * 1024 && names.size < 100000 && !names.has(id));
      names.add(id);
      nodes.set(testId, {parts, id, parentId, nesting, name, done: false, hasChildren: false});
    } else {
      const node = nodes.get(testId);
      ensure(node && !node.done && node.name === name && node.parentId === parentId && node.nesting === nesting);
      node.done = true;
      if (data.details.type === 'suite') {
        ensure(node.hasChildren);
        state.suites++;
      } else {
        ensure(data.details.type === 'test');
        state.tests++;
        passed.push(node.id);
      }
    }
  }

  const stream = run({files, cwd: root, isolation: 'process', concurrency: 1, execArgv: [], argv: []});
  for await (const event of stream) {
    // Drain the stream even on failure so no child is left running.
    if (failed) continue;
    try { record(event); } catch { failed = true; }
  }
  ensure(!failed && complete && passed.length === totals.tests);
  const ids = '[' + passed.sort().join(',') + ']';
  return {tests: passed.length, suite_sha256: createHash('sha256').update(ids).digest('hex')};
}

async function main() {
  ensure(process.platform === 'linux' && process.arch === 'x64'
    && process.report.getReport().header.glibcVersionRuntime
    && process.getuid() === 65534 && process.geteuid() === 65534
    && process.execPath === '/usr/local/bin/node' && __filename === '/checker/run.cjs'
    && process.argv.length === 2 && process.execArgv.length === 0
    && !process.env.NODE_OPTIONS && !process.env.NODE_PATH);
  const result = await check('/work');
  process.stdout.write(JSON.stringify(result) + '\n');
  process.exitCode = 0;
}

if (require.main === module) {
  process.exitCode = 1;
  main().catch(() => { process.exitCode = 1; });
} else {
  module.exports = {check};
}
