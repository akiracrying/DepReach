'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const {openReport} = require('./ci_dom_check.cjs');

const report = directory => openReport(path.join(process.argv[2], directory, 'index.html'));
const counters = d => [...d.querySelectorAll('#watch-summary strong')].map(e => Number(e.textContent.trim()));
const w = report('output');
const d = w.document;
assert.equal(d.querySelector('h1').textContent.trim(), 'Saved SBOM recheck');
assert.match(d.querySelector('#watch-scope').textContent, /checkout/i);
assert.match(d.querySelector('#watch-replay').textContent, /Previous OSV snapshot replayed.*3.*2/);
assert.deepEqual(counters(d), [3, 2, 6, 1]);
const changes = [...d.querySelectorAll('#watch-changes .watch-event')];
assert.deepEqual(changes.map(item => item.dataset.kind).sort(), [
  'advisory_unconfirmed', 'fix_hints_changed', 'mitigation_expired', 'new_advisory',
  'release_metadata_available', 'severity_changed',
]);
assert.match(changes.find(item => item.dataset.kind === 'severity_changed').textContent, /LOW\s*→\s*HIGH/);
assert.equal(d.querySelectorAll('#watch-unconfirmed .unconfirmed-finding').length, 1);
assert.match(d.querySelector('#watch-unconfirmed').textContent, /TEST-waiting/);
const results = () => [...d.querySelectorAll('.finding')].filter(row => !row.hidden);
const filter = d.getElementById('level'), search = d.getElementById('search');
assert.equal(results().length, 2);
filter.value = 'HIGH';
filter.dispatchEvent(new w.Event('change'));
assert.equal(results().length, 1);
assert.match(results()[0].textContent, /TEST-client/);
search.value = 'bridge';
search.dispatchEvent(new w.Event('input'));
assert.equal(results().length, 0);
assert(!d.getElementById('no-match').hidden);
assert(!d.querySelector('#watch-unconfirmed').hidden);
assert(!d.querySelector('#watch-changes').hidden);
w.close();

const pending = report('still-open');
const doc = pending.document;
assert.equal(doc.querySelector('#watch-replay'), null);
assert.deepEqual(counters(doc), [3, 0, 0, 3]);
assert.equal(doc.querySelectorAll('#search, #level, .finding, #no-match').length, 0);
assert.equal(doc.querySelectorAll('.unconfirmed-finding').length, 3);
assert.match(doc.querySelector('#watch-current').textContent, /unconfirmed/i);
assert.doesNotMatch(doc.body.textContent, /no matches for the versions checked/i);
pending.close();
console.log('Watch events, pending risks, filtering, empty state and CSP passed');
