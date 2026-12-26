'use strict';
// Parse only generated fixture pages. No scripts or external resources.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {JSDOM} = require(path.resolve(process.argv[3] || 'reports/report-dom-tools/node_modules', 'jsdom'));

const root = process.argv[2];
const title = value => value[0].toUpperCase() + value.slice(1);
const text = (node, selector) => node.querySelector(selector).textContent.trim();
const pages = ['demo', 'preview', 'supply', 'partial', 'error', 'markup', 'empty', 'omitted', 'reach'];
let citations = 0;
for (const name of pages) {
  const file = path.join(root, name + '.html');
  const report = JSON.parse(fs.readFileSync(path.join(root, name + '.json'), 'utf8'));
  const {window: w} = new JSDOM(fs.readFileSync(file, 'utf8'), {url: pathToFileURL(file).href});
  const d = w.document;
  const csp = d.querySelector('meta[http-equiv="Content-Security-Policy"]').content;
  for (const directive of ["default-src 'none'", "base-uri 'none'", "form-action 'none'"]) {
    assert(csp.includes(directive));
  }
  assert(!csp.includes('unsafe-inline'));
  assert.equal(d.querySelectorAll('style').length, 1);
  const hash = crypto.createHash('sha256').update(d.querySelector('style').textContent).digest('base64');
  assert(csp.includes("style-src 'sha256-" + hash + "'"));
  assert.match(d.querySelector('meta[name=viewport]').content, /width=device-width/);
  assert.equal(d.querySelectorAll('script, [src], iframe, img, form, link, object, embed, [style]').length, 0);
  for (const el of d.querySelectorAll('*')) {
    assert(!el.getAttributeNames().some(key => key.startsWith('on')));
  }
  const ids = [...d.querySelectorAll('[id]')].map(e => e.id);
  assert.equal(new Set(ids).size, ids.length);
  const reach = report.scope === 'reachability';
  assert.equal(text(d, 'h1'), reach ? 'Reviewed reachability' :
    report.scope === 'supply-chain' ? 'npm lockfile changes' : 'Dependency updates');
  if (reach) assert.match(text(d, '#reach-limits'), /Missing observations do not imply safety/);
  assert.equal(text(d, '#mode'), report.dry_run ? 'Request preview' : 'AI review');
  assert.equal(text(d, '#status'), title(report.status));
  assert.equal(text(d, '#scan-exit'), String(report.scan_exit_code));
  assert.match(text(d, '#advisory'), /^Advisory only\./);
  assert.equal(text(d, '#budget .input-chars'), String(report.input_chars));
  assert.equal(text(d, '#budget .output-tokens'), String(report.reserved_output_tokens));
  assert.equal(Boolean(d.querySelector('#empty')), !report.entries.length);
  assert.equal(Boolean(d.querySelector('#omitted')), Object.keys(report.omitted).length > 0);
  assert.equal(Boolean(d.querySelector('#preview-note')), report.dry_run);
  if (report.dry_run) {
    assert.match(text(d, '#preview-note'), /No requests were sent\./);
    assert.match(text(d, '#preview-note'), /JSON/);
  }
  const cards = [...d.querySelectorAll('article.entry')];
  assert.equal(cards.length, report.entries.length);
  let pageLinks = 0;
  for (const [index, entry] of report.entries.entries()) {
    const card = cards[index];
    const id = 'entry-' + (index + 1);
    const kind = reach ? 'Finding ' + entry.finding_index :
      entry.event_index ? 'Event ' + entry.event_index : 'Action ' + entry.action_index;
    assert.equal(card.id, id);
    assert.equal(text(card, 'h2'), 'Project ' + entry.project_index + ' · ' + kind);
    assert.equal(text(card, '.entry-status'), title(entry.status));
    assert.equal(Boolean(card.querySelector('.error-message')), entry.status === 'error');
    assert.equal(card.querySelectorAll('.fact').length, entry.evidence.length);
    for (const fact of entry.evidence) {
      assert(card.querySelector('.fact#' + id + '-' + fact.id));
    }
    const links = [...card.querySelectorAll('.citations a')];
    const opinion = card.querySelector('.opinion');
    const steps = card.querySelectorAll('.recommendations li');
    if (!entry.opinion) {
      assert(!opinion && !links.length && !steps.length);
      continue;
    }
    assert.equal(opinion.textContent.trim(), entry.opinion.summary);
    assert.equal(opinion.querySelectorAll('a, strong, mark, img').length, 0);
    assert.equal(steps.length, entry.opinion.next_steps.length);
    assert.deepEqual(links.map(a => a.getAttribute('href')), entry.opinion.evidence_ids.map(key => '#' + id + '-' + key));
    for (const link of links) {
      const target = d.getElementById(link.hash.slice(1));
      assert(target.matches('.fact') && target.closest('article.entry') === card);
      assert(!target.closest('[hidden], details:not([open])'));
      w.location.hash = link.hash;
      assert.equal(d.querySelector(':target'), target);
      pageLinks++;
    }
  }
  assert.equal(d.querySelectorAll('[href]').length, pageLinks);
  citations += pageLinks;
  w.close();
}
assert(citations > 0);
console.log(pages.length + ' explanation views and ' + citations + ' local evidence links passed');
