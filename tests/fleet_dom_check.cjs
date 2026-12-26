'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {JSDOM} = require(path.resolve(process.argv[3] || 'reports/report-dom-tools/node_modules', 'jsdom'));

function openReport(folder) {
  const page = fs.readFileSync(path.join(process.argv[2], folder, 'index.html'), 'utf8');
  const w = new JSDOM(page, {runScripts: 'outside-only'}).window;
  const d = w.document;
  const csp = d.querySelector('[http-equiv="Content-Security-Policy"]').content;
  assert.match(csp, /default-src 'none'/);
  assert.equal(d.querySelectorAll('script').length, 1);
  assert.equal(d.querySelectorAll('img, [src], iframe, link, [onclick], [href]').length, 0);
  for (const el of d.querySelectorAll('style, script')) {
    const digest = crypto.createHash('sha256').update(el.textContent).digest('base64');
    assert(csp.includes("'sha256-" + digest + "'"));
  }
  assert.match(d.querySelector('meta[name=viewport]').content, /width=device-width/);
  assert([...d.styleSheets[0].cssRules].some(r => r.media && r.cssText.includes('.occurrence')));
  assert.equal(d.querySelector('h1').textContent.trim(), 'Fleet overview');
  w.eval(d.querySelector('script').textContent);
  return w;
}

const w = openReport('output'), d = w.document;
const field = id => d.getElementById(id);
const groups = () => [...d.querySelectorAll('#queue details.group')].filter(e => !e.hidden);
const filter = (id, value) => {
  const el = field(id);
  el.value = value;
  el.dispatchEvent(new w.Event(id === 'search' ? 'input' : 'change'));
};
const count = n => {
  assert.equal(groups().length, n);
  assert.equal(field('count').textContent, n + ' of 3 groups shown');
  assert.equal(field('no-match').hidden, n !== 0);
};
assert.deepEqual([...d.querySelectorAll('#metrics dd')].map(e => Number(e.textContent)), [4, 1, 3, 1, 1]);
assert.match(field('incomplete').textContent, /1 unavailable.*1 partial/);
assert.match(field('status').textContent, /error/i);
assert.equal(d.querySelectorAll('#services .service[data-status=complete]').length, 3);
assert.equal(d.querySelectorAll('#services .service[data-status=partial]').length, 1);
assert.equal(d.querySelectorAll('#services .service[data-status=unavailable]').length, 1);
assert.match(field('services').textContent, /Tests · not run/);
count(3);
const mixed = groups()[0];
assert.equal(mixed.dataset.state, 'mixed');
assert.equal(mixed.dataset.level, 'HIGH');
assert.match(mixed.textContent, /EPSS 61.00%/);
mixed.querySelector('summary').click();
assert(mixed.open);
assert.equal(mixed.querySelectorAll('.occurrence[data-state=current]').length, 1);
assert.equal(mixed.querySelectorAll('.occurrence[data-state=unconfirmed]').length, 1);
filter('state', 'current');
count(3);
filter('state', 'unconfirmed');
count(1);
assert.equal(groups()[0], mixed);
filter('level', 'CRITICAL');
count(0);
filter('state', '');
count(1);
filter('search', ' INvEnTory ');
count(1);
field('kev-only').click();
count(0);
field('reset').click();
count(3);
assert.equal(d.activeElement, field('search'));
field('kev-only').click();
count(1);
assert.equal(groups()[0], mixed);
field('reset').click();
filter('search', 'jobs/package-lock.json');
count(1);
assert.equal(groups()[0].querySelectorAll('.occurrence').length, 2);
assert.equal(d.querySelectorAll('#services .service').length, 5);
w.close();

const empty = openReport('clean');
assert.equal(empty.document.querySelectorAll('#queue .group').length, 0);
assert(!empty.document.getElementById('incomplete'));
assert.equal(empty.document.getElementById('count').textContent, '0 of 0 groups shown');
empty.close();
console.log('Fleet service health, coverage, mixed states, priority filters, empty state and CSP passed');
