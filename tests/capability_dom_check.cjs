// Run only the local capability explorer's embedded script, without resource loading.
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
const all = Array.from(d.querySelectorAll('details'));
assert(all.length > 8);
assert.equal(d.querySelectorAll('[href]').length, all.length);
for (const a of d.querySelectorAll('a')) {
  assert(a.href.startsWith('https://github.com/akiracrying/DepReach/blob/main/docs/'));
  assert.equal(a.rel, 'noreferrer');
}
assert.match(d.querySelector('meta[name=viewport]').content, /width=device-width/);
assert(Array.from(d.styleSheets[0].cssRules).some(rule =>
  rule.media && rule.conditionText.includes('max-width') && rule.cssText.includes('summary')));
assert(byId('controls').hidden);
assert(byId('search').labels.length && byId('calls').labels.length && byId('repair').labels.length);
assert.equal(byId('status').getAttribute('role'), 'status');
w.eval(d.querySelector('script').textContent);
assert(!byId('controls').hidden);
const visible = () => all.filter(el => !el.hidden);
function search(query) {
  byId('search').value = query;
  byId('search').dispatchEvent(new w.Event('input'));
}
assert.equal(visible().length, all.length);
search('deno.lock --deno-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['deno']);
search('apk-installed --apk-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['apk']);
search('dpkg-status --dpkg-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['dpkg']);
search('manifest.toml --gleam-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['gleam']);
search('Groovy --jvm-jars');
assert.deepEqual(visible().map(el => el.dataset.id).sort(), ['gradle', 'jvm']);
search('Manifest.toml --julia-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['julia']);
search('purl-inventory.json --purl-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['purl']);
search('Podfile.lock --cocoapods-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['cocoapods']);
search('cpanfile.snapshot --carton-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['carton']);
search('luarocks.lock --luarocks-build');
assert.deepEqual(visible().map(el => el.dataset.id), ['luarocks']);
byId('clear').click();
byId('calls').click();
assert.deepEqual(visible(), all.filter(el => el.dataset.calls === 'yes'));
assert(visible().some(el => el.dataset.id === 'gradle' && el.textContent.includes('--jvm-jars')));
assert(visible().some(el => el.dataset.id === 'pub' && el.textContent.includes('--dart-sources')));
assert(visible().some(el => el.dataset.id === 'swift' && el.textContent.includes('--swift-sil')));
assert(visible().some(el => el.dataset.id === 'rebar' && el.textContent.includes('--erlang-beams')));
assert(visible().some(el => el.dataset.id === 'hex' && el.textContent.includes('--elixir-beams')));
assert(visible().some(el => el.dataset.id === 'gleam' && el.textContent.includes('--gleam-beams')));
assert(visible().some(el => el.dataset.id === 'renv' && el.textContent.includes('--r-sources')));
assert(visible().some(el => el.dataset.id === 'julia' && el.textContent.includes('--julia-sources')));
assert(visible().some(el => el.dataset.id === 'cabal' && el.textContent.includes('--haskell-calls')));
assert(visible().some(el => el.dataset.id === 'opam' && el.textContent.includes('--ocaml-calls')));
assert(!visible().some(el => el.dataset.id === 'yarn'));
byId('repair').click();
assert(visible().some(el => el.dataset.id === 'python'));
assert(visible().some(el => el.dataset.id === 'php' && el.textContent.includes('offline Composer')));
assert(visible().every(el => el.dataset.repair === 'yes' && el.dataset.calls === 'yes'));
search('  GeMfIlE.LoCk ');
assert.deepEqual(visible().map(el => el.dataset.id), ['ruby']);
assert(visible()[0].textContent.includes('offline RubyGems'));
search('  PuBsPeC.LoCk ');
assert.deepEqual(visible().map(el => el.dataset.id), ['pub']);
assert(visible()[0].textContent.includes('offline Pub'));
search('  PaCkAgE.ReSoLvEd ');
assert.equal(visible().length, 0);
assert(!byId('empty').hidden && byId('expand').disabled);
byId('repair').click();
search('--ruby-sources gemfile.lock');
assert.deepEqual(visible().map(el => el.dataset.id), ['ruby']);
assert.equal(byId('status').textContent, '1 of ' + all.length + ' shown');
assert(byId('empty').hidden);
byId('expand').click();
assert(visible()[0].open);
assert.equal(all.filter(el => el.open).length, 1);
byId('expand').click();
assert(!visible()[0].open);
visible()[0].querySelector('summary').click();
assert(visible()[0].open);
search('</details><img src=x>');
assert.equal(visible().length, 0);
assert(!d.querySelector('img'));
byId('clear').click();
assert.equal(visible().length, all.length);
assert.equal(d.activeElement, byId('search'));
assert(!byId('calls').checked && !byId('repair').checked && !byId('search').value);
byId('expand').click();
assert(all.every(el => el.open));
byId('expand').click();
assert(all.every(el => !el.open));
// Native details toggles are queued. Let them finish before discarding the document.
w.setTimeout(() => {
  assert.equal(byId('expand').textContent, 'Expand shown');
  w.close();
  console.log('Capability search, scoped filters, expansion, offline resources and CSP passed');
}, 0);
