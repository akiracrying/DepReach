// Local DOM behavior check; no browser, network resources or target code execute.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const modules = path.resolve(process.argv[3] || 'reports/report-dom-tools/node_modules');
const {JSDOM} = require(path.join(modules, 'jsdom'));
const html = fs.readFileSync(process.argv[2], 'utf8');
const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');
async function check(withGraph) {
  const dom = new JSDOM(html, {runScripts:'outside-only', pretendToBeVisual:true});
  const w = dom.window, d = w.document;
  const errors=[]; w.addEventListener('error', event => errors.push(event.error));
  if (withGraph) w.eval(fs.readFileSync(path.join(modules, 'd3/dist/d3.min.js'), 'utf8'));
  const staticRows = [...d.querySelectorAll('#vuln-table tbody tr')];
  assert(staticRows.length && staticRows.every(row => !row.hidden && row.textContent.trim()));
  w.eval(inline);
  const rows = [...d.querySelectorAll('#vuln-table tbody tr')];
  const visible = () => rows.filter(r => r.style.display !== 'none');
  assert(rows.length > 0);
  assert.equal(visible().length, rows.length);
  assert(rows.every(r => r.cells.length === 5));
  assert(!d.querySelector('#dependency-map').open);
  assert(d.querySelector('#hide-clean-nodes').checked);
  assert.equal(d.querySelectorAll('#graph circle').length, 0);
  for (const paths of d.querySelectorAll('.installation-paths')) {
    assert(!paths.open);
    paths.querySelector('summary').click();
    assert(paths.open);
    assert.equal(paths.querySelectorAll('script, img').length, 0);
    assert(paths.textContent.includes('npm lockfile'));
    paths.querySelector('summary').click();
    assert(!paths.open);
  }
  d.querySelector('#dependency-map').open = true;
  d.querySelector('#dependency-map').dispatchEvent(new w.Event('toggle'));
  if (withGraph) {
    assert(d.querySelectorAll('#graph circle').length > 0);
    assert(d.querySelectorAll('#graph circle').length <= 150);
    assert.equal(d.querySelectorAll('#graph circle[fill="#3fb950"]').length, 0);
    const circlesBefore = d.querySelectorAll('#graph circle').length;
    d.querySelector('#hide-clean-nodes').checked = false;
    d.querySelector('#hide-clean-nodes').dispatchEvent(new w.Event('change'));
    assert(d.querySelectorAll('#graph circle').length >= circlesBefore);
    if (d.querySelectorAll('#graph circle').length > 14) {
      assert([...d.querySelectorAll('#graph text')].some(t => t.style.visibility === 'hidden'));
    }
  } else assert(d.querySelector('#graph-note').textContent.includes('unavailable offline'));
  const search = d.querySelector('#finding-search');
  search.value = 'NONEXISTENT_79459'; search.dispatchEvent(new w.Event('input'));
  assert.equal(visible().length, 0);
  assert(!d.querySelector('#no-matches').hidden);
  search.value = ''; search.dispatchEvent(new w.Event('input'));
  assert.equal(visible().length, rows.length);
  for (const excerpt of d.querySelectorAll('.source-excerpt')) {
    assert(!excerpt.open);
    assert.equal(excerpt.querySelectorAll('script, img').length, 0);
    const code = excerpt.querySelector('code');
    assert(code && code.textContent.length > 0);
    excerpt.querySelector('summary').click();
    assert(excerpt.open);
    excerpt.querySelector('summary').click();
    assert(!excerpt.open);
  }
  const symbolCard = [...d.querySelectorAll('details.card')].find(card => card.querySelector('summary')?.textContent.startsWith('JS function target candidates'));
  if (symbolCard) {
    assert(!symbolCard.open);
    assert.equal(symbolCard.querySelectorAll('script, img').length, 0);
    assert(symbolCard.querySelectorAll('li').length <= 8);
    assert(symbolCard.textContent.includes('Static path candidates from selected entry files · 2'));
    assert(symbolCard.textContent.includes('symbols/entrypoints.json'));
    symbolCard.querySelector('summary').click(); assert(symbolCard.open);
    symbolCard.querySelector('summary').click(); assert(!symbolCard.open);
  }
  const status = rows[0].dataset.status;
  d.querySelector('[data-filter-state="'+status+'"]').click();
  assert.equal(visible().length, rows.filter(r => r.dataset.status === status).length);
  const severity = d.querySelector('#severity-filter');
  severity.value = rows[0].dataset.severity; severity.dispatchEvent(new w.Event('change'));
  assert.equal(visible().length, rows.filter(r => r.dataset.status === status && r.dataset.severity === severity.value).length);
  d.querySelector('#clear-filter').click();
  assert.equal(visible().length, rows.length);
  const select = (id, value) => {
    const control = d.getElementById(id + '-filter');
    control.value = value;
    assert.equal(control.value, value);
    control.dispatchEvent(new w.Event('change'));
  };
  const sample = rows.find(row => row.dataset.relationship === 'direct') || rows[0];
  select('severity', sample.dataset.severity);
  select('relationship', sample.dataset.relationship.split(' ')[0]);
  select('fix', sample.dataset.fix);
  select('evidence', sample.dataset.evidence);
  assert(visible().includes(sample));
  assert(visible().every(row => row.dataset.fix === sample.dataset.fix &&
    row.dataset.evidence === sample.dataset.evidence && row.dataset.severity === sample.dataset.severity &&
    row.dataset.relationship.split(' ').includes(sample.dataset.relationship.split(' ')[0])));
  select('evidence', 'parent_call');
  const parents = rows.filter(row => row.dataset.evidence === 'parent_call' &&
    row.dataset.fix === sample.dataset.fix && row.dataset.severity === sample.dataset.severity &&
    row.dataset.relationship.split(' ').includes(sample.dataset.relationship.split(' ')[0]));
  assert.deepEqual(visible(), parents);
  select('evidence', 'package_call');
  assert(!visible().some(row => parents.includes(row)));
  const searchBox = d.querySelector('#finding-search');
  searchBox.value = 'no-match-48851';
  searchBox.dispatchEvent(new w.Event('input'));
  assert.equal(visible().length, 0);
  assert(!d.querySelector('#no-matches').hidden);
  assert.equal(d.querySelector('#results-count').textContent, '0 of '+rows.length+' findings');
  d.querySelector('#clear-filter').click();
  assert.equal(visible().length, rows.length);
  assert(d.querySelector('#no-matches').hidden);
  for (const id of ['relationship', 'fix', 'evidence']) assert.equal(d.getElementById(id+'-filter').value, '');
  assert.equal(d.activeElement, searchBox);
  const detail = rows[0].querySelector('details');
  detail.open = true;
  severity.focus();
  const key = (name, opts = {}) => new w.KeyboardEvent('keydown',
    {key:name, bubbles:true, cancelable:true, ...opts});
  severity.dispatchEvent(key('k', {ctrlKey:true, isComposing:true}));
  assert.equal(d.activeElement, severity);
  severity.dispatchEvent(key('k', {ctrlKey:true}));
  assert.equal(d.activeElement, searchBox);
  searchBox.value = 'unmatched'.repeat(200);
  searchBox.dispatchEvent(new w.Event('input'));
  assert.equal(visible().length, 0);
  searchBox.dispatchEvent(key('Escape'));
  assert.equal(d.activeElement, searchBox);
  assert.equal(visible().length, rows.length);
  assert(detail.open);
  detail.open = false;
  const totals = d.querySelector('#installation-count');
  const savedIds = rows.map(row => row.dataset.instances);
  rows.forEach((row, i) => { row.dataset.instances = JSON.stringify(i < 2 ? ['a','b'] : []); });
  d.querySelector('#clear-filter').click();
  assert.equal(totals.textContent, 'Across visible finding rows: 2 identified installations, '+(rows.length-2)+' rows without identity');
  select('severity', rows[0].dataset.severity);
  select('status', rows[0].dataset.status);
  assert.equal(totals.textContent, 'Across visible finding rows: 2 identified installations, 0 rows without identity');
  rows.forEach((row, i) => { row.dataset.instances = savedIds[i]; });
  d.querySelector('#clear-filter').click();
  const chip = d.querySelector('.package-chip');
  if (chip) {
    chip.click();
    assert.equal(visible().length, rows.filter(r => r.dataset.package === chip.dataset.package).length);
    d.querySelector('#clear-filter').click();
  }
  assert(d.querySelector('#results-count').textContent.includes(rows.length+' of '+rows.length));
  await new Promise(resolve => setTimeout(resolve, 30));
  if (w.depreachGraphSimulation) w.depreachGraphSimulation.stop();
  assert.deepEqual(errors, []);
  dom.window.close();
  return {withGraph, findings:rows.length, passed:true};
}
(async () => console.log(JSON.stringify([await check(false), await check(true)], null, 2)))().catch(error => {console.error(error); process.exitCode=1;});
