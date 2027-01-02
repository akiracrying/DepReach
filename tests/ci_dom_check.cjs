const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {JSDOM} = require(path.resolve(process.argv[3] || 'reports/report-dom-tools/node_modules', 'jsdom'));

function openReport(file) {
  const dom = new JSDOM(fs.readFileSync(file, 'utf8'), {runScripts: 'outside-only'});
  const w = dom.window, d = w.document;
  const csp = d.querySelector('[http-equiv="Content-Security-Policy"]').content;
  assert.equal(d.querySelectorAll('script').length, 1);
  assert.equal(d.querySelectorAll('img, [src], [onerror], iframe, link, [onclick]').length, 0);
  for (const link of d.querySelectorAll('[href]')) {
    assert.equal(link.tagName, 'A');
    assert.match(link.getAttribute('href'), /^#(first-blocker|scan-decision|skipped-input-0|comparison-gaps)$/);
    assert(d.getElementById(link.getAttribute('href').slice(1)));
  }
  for (const el of d.querySelectorAll('style, script')) {
    const digest = crypto.createHash('sha256').update(el.textContent).digest('base64');
    assert(csp.includes("'sha256-" + digest + "'"));
  }
  assert.match(d.querySelector('meta[name=viewport]').content, /width=device-width/);
  const rules = Array.from(d.styleSheets[0].cssRules);
  const mobile = rules.find(rule => rule.media && rule.conditionText.includes('max-width'));
  assert(mobile && mobile.cssText.includes('.decision'));
  w.eval(d.querySelector('script').textContent);
  return w;
}

function checkDecision(w) {
  const d = w.document;
  const decision = d.getElementById('scan-decision');
  assert.match(decision.textContent, /partial/i);
  assert.match(decision.textContent, /Policy triggered/i);
  const jump = d.getElementById('jump-blocker');
  assert.equal(jump.getAttribute('href'), '#first-blocker');
  const target = d.getElementById('first-blocker');
  target.open = false;
  const search = d.getElementById('search');
  search.value = 'nonexistent-01234';
  search.dispatchEvent(new w.Event('input'));
  jump.click();
  assert(target.hidden && !target.open);
  assert.match(d.getElementById('jump-message').textContent, /filtered out/);
  d.getElementById('clear').click();
  jump.focus();
  jump.click();
  assert.equal(d.activeElement, target.querySelector('summary'));
  assert(target.open);
  target.querySelector('.note summary').click();
  const ta = target.querySelector('textarea');
  assert(ta.readOnly && ta.value.length > 0);
  ta.focus();
  ta.select();
  assert.equal(ta.selectionStart, 0);
  assert.equal(ta.selectionEnd, ta.value.length);
  assert(ta.value.includes('node_modules/parent/node_modules/lib'));
  assert(ta.value.includes('Installation: node_modules/lib |'));
  target.querySelector('a[href="#scan-decision"]').click();
  assert.equal(d.activeElement, decision);
}

module.exports = {openReport, checkDecision};
if (require.main !== module) return;

const w = openReport(process.argv[2]), d = w.document;
const search = d.getElementById('search'), level = d.getElementById('level');
const results = () => [...d.querySelectorAll('.finding')].filter(row => !row.hidden);
assert.match(d.querySelector('.proposal').textContent, /metadata only/);
assert.match(d.querySelector('.rescan').textContent, /2 matches removed · 0 remaining/);
assert.equal(d.querySelectorAll('.proposal .target').length, 2);
const status = d.querySelector('main > .bar').textContent;
assert.match(status, /Application tests not run/);
assert.match(status, /Files written 1/);
assert.match(status, /Draft PR not run/);
assert.equal(d.querySelectorAll('.source code').length, 2);
d.querySelector('.sources summary').click();
assert(d.querySelector('.sources').open);
assert.match(d.querySelector('.sources code').textContent, /SHA-256 · [a-f0-9]{64}/);
assert.equal(results().length, 2);
level.value = 'HIGH';
level.dispatchEvent(new w.Event('change'));
assert.equal(results().length, 1);
assert(results()[0].textContent.includes('TEST-client'));
results()[0].querySelector('summary').click();
assert(results()[0].open);
assert.match(results()[0].textContent, /Open risk in original input/);
assert.match(results()[0].textContent, /Example <\/script><img/);
assert.deepEqual([...results()[0].querySelectorAll('.decision code')].map(e => e.textContent), ['1.1', '1.2']);
assert.equal(results()[0].querySelector('.decision .written').textContent, 'written');
search.value = 'BridGe';
search.dispatchEvent(new w.Event('input'));
assert.equal(results().length, 0);
assert(!d.getElementById('no-match').hidden);
level.value = '';
level.dispatchEvent(new w.Event('change'));
assert.equal(results().length, 1);
assert(d.getElementById('no-match').hidden);
assert(results()[0].textContent.includes('TEST-bridge'));
assert.equal(d.getElementById('count').textContent, '1 of 2 shown');
search.value = '1.2';
search.dispatchEvent(new w.Event('input'));
assert.equal(results().length, 1);
assert(results()[0].textContent.includes('TEST-client'));
w.close();

const empty = openReport(path.resolve(path.dirname(process.argv[2]), '../empty/index.html'));
assert.match(empty.document.body.textContent, /No matches for the versions checked/);
assert.equal(empty.document.querySelectorAll('#search, #level, .finding, #no-match').length, 0);
empty.close();
console.log('CI update evidence, sources, search, empty state, escaping and CSP passed');
