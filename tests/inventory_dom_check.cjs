// Run only the local inventory matrix's embedded script, without resource loading.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {JSDOM, VirtualConsole} = require(path.resolve(process.argv[3] || 'reports/report-dom-tools/node_modules', 'jsdom'));

const virtualConsole = new VirtualConsole();
virtualConsole.on('jsdomError', error => { throw error; });
const w = new JSDOM(fs.readFileSync(process.argv[2], 'utf8'), {runScripts: 'outside-only', virtualConsole}).window;
const d = w.document;
const byId = id => d.getElementById(id);
const policy = d.querySelector('[http-equiv="Content-Security-Policy"]').content;
assert.match(policy, /default-src 'none'/);
assert(!policy.includes('unsafe-inline'));
assert.equal(d.querySelectorAll('script').length, 1);
assert.equal(d.querySelectorAll('style').length, 1);
assert.equal(d.querySelectorAll('img, [src], iframe, link, [onclick], [style]').length, 0);
for (const el of d.querySelectorAll('style, script')) {
  const hash = crypto.createHash('sha256').update(el.textContent).digest('base64');
  assert(policy.includes("'sha256-" + hash + "'"));
}
const form = d.querySelector('form');
const controls = JSON.parse(fs.readFileSync(path.join(path.dirname(process.argv[2]), 'summary.json'), 'utf8'));
const rows = Array.from(d.querySelectorAll('details'));
const visible = () => rows.filter(row => !row.hidden);
assert.equal(rows.length, controls.profiles);
assert.equal(d.querySelectorAll('tbody tr').length, Object.keys(controls.native).length);
assert(form.hidden && rows.every(row => !row.hidden && row.textContent.includes('Inventory · guard')));
assert.equal(d.querySelectorAll('dd code').length,
  controls.controls.length + (controls.calls ? controls.calls.controls.length : 0));
assert(d.querySelector('meta[name=viewport]').content.includes('width=device-width'));
w.eval(d.querySelector('script').textContent);
assert(!form.hidden && byId('count').getAttribute('role') === 'status');
const search = form.elements.query, view = form.elements.view;
function filter(q, key) {
  search.value = q;
  view.value = key;
  view.dispatchEvent(new w.Event('change', {bubbles: true}));
  assert.equal(byId('count').textContent, visible().length + ' of ' + rows.length + ' profiles shown');
  return visible().map(row => row.querySelector('strong code').textContent);
}
assert.deepEqual(filter('   ComPoser.LoCk  ', 'path-transitive'), ['php']);
assert.deepEqual(filter('composer.lock', 'path-unknown'), ['php']);
assert.deepEqual(filter('apk-installed', 'advisory-withheld'), ['apk']);
assert.deepEqual(filter('dpkg-status', 'advisory-withheld'), ['dpkg']);
assert.deepEqual(filter('Manifest.toml', 'advisory-withheld').sort(), ['gleam', 'julia']);
assert.deepEqual(filter('Gemfile.lock', 'call-unsupported'), ['ruby']);
assert.deepEqual(filter('', 'calls').sort(), Object.keys(controls.calls?.adapters || {}).sort());
if (controls.passed) assert.deepEqual(filter('', 'failures'), []);
search.value = '</details><img src=x>';
search.dispatchEvent(new w.Event('input', {bubbles: true}));
assert.equal(visible().length, 0);
assert(!d.querySelector('img'));
byId('clear').click();
assert.equal(d.activeElement, search);
assert.equal(visible().length, rows.length);
assert.equal(view.value, '');
w.close();
console.log('Inventory controls, local evidence, search, filters and CSP passed');
