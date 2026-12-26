'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {inputs, checkTree, withRegistry, install} = require('../scripts/check_pnpm.cjs');

const [mode, root, source, digest, tar] = process.argv.slice(2);
const load = () => inputs(root, source, digest);
const tmp = process.cwd();

async function validate(model) {
  assert.throws(() => inputs(root, source, undefined));
  assert.throws(() => inputs(root, source, '0'.repeat(64)));
  const [row] = model.rows.values();
  for (const file of [path.join(root, 'pnpm-lock.yaml'), path.join(root, 'package.json'),
    path.join(source, 'registry.json'), path.join(source, row.file)]) {
    const raw = fs.readFileSync(file);
    fs.appendFileSync(file, ' ');
    assert.throws(load);
    fs.writeFileSync(file, raw);
  }
  for (const name of ['node_modules', '.npmrc', '.pnpmfile.cjs', 'pnpm-workspace.yaml', 'package-lock.json']) {
    const file = path.join(root, name);
    fs.writeFileSync(file, 'private configuration');
    assert.throws(load);
    fs.unlinkSync(file);
  }
  load();
  fs.writeFileSync(path.join(source, 'pnpm.tgz'), 'invalid CLI');
  const before = fs.readdirSync(tmp);
  await assert.rejects(install(root, source, tmp, digest, ''), /incomplete pnpm verification/);
  assert.deepEqual(fs.readdirSync(tmp), before);
}

function request(url, options = {}) {
  return new Promise((resolve, reject) => {
    http.get(url, options, response => {
      const chunks = [];
      response.on('data', data => chunks.push(data));
      response.on('end', () => resolve([response.statusCode, Buffer.concat(chunks)]));
    }).on('error', reject);
  });
}

async function registry(model) {
  await assert.rejects(withRegistry(model.rows, async () => {}));
  await withRegistry(model.rows, async base => {
    assert.match(base, /^http:\/\/127\.0\.0\.1:[0-9]+\/$/);
    const [row] = model.rows.values();
    const {name, version, dependencies, integrity} = row;
    const tarball = base + '@scope/demo/-/demo-1.0.0.tgz';
    for (const route of ['@scope/demo', '@scope%2fdemo', '@scope%2Fdemo']) {
      const [code, body] = await request(base + route);
      assert.equal(code, 200);
      assert.deepEqual(JSON.parse(body), {name, versions: {
        [version]: {name, version, dependencies, dist: {integrity, tarball}},
      }});
    }
    for (const route of ['other', 'registry.json', 'pnpm.tgz', '@scope/demo?x', '@scope/demo/-/demo-1.0.1.tgz']) {
      assert.deepEqual(await request(base + route), [404, Buffer.alloc(0)]);
    }
    assert.equal((await request(tarball, {method: 'POST'}))[0], 404);
    assert.equal((await request(tarball, {headers: {host: 'other.local'}}))[0], 404);
    assert.deepEqual(await request(tarball), [200, row.archive]);
  });
}

async function frozen(model) {
  await install(root, source, tmp, digest, tar);
  const base = path.join(root, 'node_modules');
  const direct = fs.realpathSync(path.join(base, Object.keys(model.roots)[0]));
  const child = path.join(path.dirname(direct), 'demo');
  const target = model.rows.size > 1 ? fs.realpathSync(child) : direct;
  const file = path.join(target, 'package.json');
  const raw = fs.readFileSync(file);
  fs.writeFileSync(file, JSON.stringify({...JSON.parse(raw), version: '2.0.0'}));
  assert.throws(() => checkTree(root, model));
  fs.writeFileSync(file, raw);
  checkTree(root, model);
  fs.symlinkSync(source, path.join(base, 'outside'), 'junction');
  assert.throws(() => checkTree(root, model));
}

process.exitCode = 1;
({inputs: validate, registry, install: frozen})[mode](load()).then(() => { process.exitCode = 0; });
