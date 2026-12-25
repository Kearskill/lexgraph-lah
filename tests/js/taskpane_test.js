// The pane shows what was really checked, and says so when nothing was.
'use strict';

const assert = require('node:assert/strict');
const { openPage } = require('./page.js');
const { openWord } = require('./word.js');

const [, , ...scripts] = process.argv;
const LATE = '5.1 The Vendor (IC 900101-14-5678) reports a data breach within 10 days of discovery.';
const at = LATE.indexOf('10 days');
const FINDING = {
  clause_id: 'SEC-5.1', category: 'Data Breach Notification', severity: 'HIGH', rationale: 'Too late [PDPA-2010-SEC-12B-V1].',
  exact_quote: LATE.replace('900101-14-5678', '[MYKAD_01]'), recommended_redline: 'Say 24 hours.',
  violated_statute_ids: ['N1'],
  source: { start: 0, end: LATE.length, edits: [{ start: at, end: at + 7, new_text: '24 hours' }] }
};
const AUDIT = {
  reference_date: '2026-12-25', overall_risk: 'HIGH', findings: [FINDING], regimes: ['ACT_709'],
  active_statutes: [{ node_id: 'N1', citation: 'Act 709 s. 12B' }],
  pii_scrub: { redaction_count: 1, placeholders: { '[MYKAD_01]': '900101-14-5678' } },
  telemetry: {}, attestation_manifest: { manifest_sha256: 'abcdef0123456789' }
};
const stream = body => ({ body: `event: complete\ndata: ${JSON.stringify(body)}\n\n` });

async function open({ paragraphs = [LATE, 'Law of Malaysia.'], answers = {}, options } = {}) {
  const word = openWord(paragraphs, options);
  const page = openPage(scripts, (url, request) => {
    const key = Object.keys(answers).find(k => url.startsWith(k));
    const answer = key ? answers[key] : {};
    return typeof answer === 'function' ? answer(request) : answer;
  }, word.globals);
  page.el('tpAccessBox').classList.add('hidden');
  await page.fire('DOMContentLoaded');
  const shown = () => page.el('tpFindingsList').innerHTML;
  const toast = () => page.el('tpToast').textContent;
  return { word, page, shown, toast, audit: scope => page.run(`tpRunAudit('${scope}')`) };
}

const tests = {
  async 'a check sends the clause in Word and shows the exact change'() {
    const { page, shown, audit } = await open({ answers: { '/compliance/stream': stream(AUDIT) } });
    assert.equal(page.el('tpHostBadge').textContent, 'WORD');
    assert.equal(page.el('tpClauseBadge').textContent, '5.1');
    await audit('selection');
    const sent = JSON.parse(page.requests.find(r => r.url === '/compliance/stream').options.body);
    assert.equal(sent.raw_text, LATE);
    assert.deepEqual(sent.regimes, [], 'the server picks every law that fits');
    assert.match(shown(), /<del>10 days<\/del> <ins>24 hours<\/ins>/);
    assert.match(shown(), /High risk/);
    assert.match(shown(), /Act 709 s. 12B/);
    assert.doesNotMatch(shown(), /PDPA-2010/, 'our own numbers mean nothing to a reader');
  },

  async 'the buttons change the contract and add a comment'() {
    const { word, page, toast, audit } = await open({ answers: { '/compliance/stream': stream(AUDIT) } });
    await audit('document');
    await page.run("tpAct('insert-comment', 0)");
    assert.equal(word.doc.comments.pop().on, '10 days');
    await page.run("tpAct('apply-redline', 0)");
    assert.equal(word.shown()[0], LATE.replace('10 days', '[-10 days-][+24 hours+]'));
    assert.match(toast(), /Tracked change made/);
    await page.run("tpAct('apply-redline', 0)");
    assert.match(toast(), /already in the contract/);
    await page.run("tpAct('insert-comment', 0)");
    assert.deepEqual(word.doc.comments, [
      { on: '24 hours', words: 'High risk: Data Breach Notification\nToo late.\nBasis: Act 709 s. 12B' }
    ]);
    // Once the paragraph says something else, nothing more is done to it.
    word.doc.paragraphs[0].chars.length = 5;
    await page.run("tpAct('insert-comment', 0)");
    assert.match(toast(), /has changed since the check/);
    assert.equal(word.doc.comments.length, 1);
  },

  async 'a failed check is not an all-clear and hides the findings of the last one'() {
    for (const [answer, why] of [
      [{ status: 500, body: 'oops' }, /error 500/],
      [{ status: 429, body: { detail: 'Too many requests' } }, /Too many requests/],
      [{ status: 422, body: { detail: [{ msg: 'text too short' }] } }, /text too short/],
      [{ body: 'event: node_update\ndata: {"node": "x"}\n\n' }, /broke off/]
    ]) {
      const answers = { '/compliance/stream': stream(AUDIT) };
      const { word, page, shown, audit } = await open({ answers });
      await audit('document');
      answers['/compliance/stream'] = answer;
      await audit('document');
      assert.match(shown(), /Not checked/);
      assert.match(shown(), why);
      assert.doesNotMatch(shown(), /10 days|No issues found/);
      await page.run("tpAct('apply-redline', 0)");
      assert.equal(word.shown()[0], LATE);
    }
  },

  async 'without a problem it says that no issue was found'() {
    const { shown, audit } = await open({ answers: { '/compliance/stream': stream({ ...AUDIT, findings: [] }) } });
    await audit('document');
    assert.match(shown(), /No issues found/);
    assert.doesNotMatch(shown(), /compliant</i);
  },

  async 'a check that the server declined is not an all-clear'() {
    const declined = { ...AUDIT, findings: [], is_abstained: true, abstention_reason: 'Outside these laws.' };
    const { shown, audit } = await open({ answers: { '/compliance/stream': stream(declined) } });
    await audit('document');
    assert.match(shown(), /Not checked/);
    assert.match(shown(), /Outside these laws/);
  },

  async 'nothing selected is not checked'() {
    const { page, shown, audit } = await open({ paragraphs: ['', LATE] });
    assert.match(page.el('tpSelectionPreview').textContent, /Nothing is selected/);
    await audit('selection');
    assert.match(shown(), /Click into a clause/);
    assert.equal(page.requests.filter(r => r.url === '/compliance/stream').length, 0);
  },

  async 'advice has no button that changes the contract'() {
    const advice = { ...FINDING, source: { ...FINDING.source, edits: [] } };
    const lost = { ...FINDING, source: null };
    const { shown, audit } = await open({ answers: { '/compliance/stream': stream({ ...AUDIT, findings: [advice, lost] }) } });
    await audit('document');
    assert.doesNotMatch(shown(), /apply-redline/);
    assert.equal(shown().match(/insert-comment/g).length, 1);
    assert.match(shown(), /Say 24 hours/);
    assert.match(shown(), /were not found in the contract/);
  },

  async 'the server gets the access key once it asked for one'() {
    const keys = [];
    const { page, shown, audit } = await open({
      answers: {
        '/compliance/stream': ({ headers }) => {
          keys.push(headers['X-API-Key'] || headers.Authorization);
          return keys.length > 1 ? stream(AUDIT) : { status: 401, body: { detail: 'no key' } };
        }
      }
    });
    await audit('document');
    assert.match(shown(), /asks for an access key/);
    assert.equal(page.el('tpAccessBox').classList.contains('hidden'), false);
    page.el('tpAccessKey').value = ' my-key ';
    page.run('tpSaveAccessKey()');
    await audit('document');
    assert.match(shown(), /High risk/);
    page.el('tpAccessKey').value = 'aa.bb.cc';
    page.run('tpSaveAccessKey()');
    await audit('document');
    assert.deepEqual(keys, [undefined, 'my-key', 'Bearer aa.bb.cc']);
  },

  async 'the exposure is worked out only from a value that the user gave'() {
    const exposure = { unhedged_exposure_gap_myr: '1500000.00', stamp_duty_assessment: { total_payable_myr: '250' }, cap_illusion_witnesses: [] };
    const { page, audit } = await open({
      answers: { '/compliance/stream': stream(AUDIT), '/api/v1/exposure/calculate': { body: exposure } }
    });
    const asked = () => page.requests.filter(r => r.url === '/api/v1/exposure/calculate');
    await audit('document');
    assert.equal(asked().length, 0);
    assert.equal(page.el('tpCapGapMyr').textContent, '—');
    page.el('tpContractValue').value = 'RM 250,000';
    await page.run('tpRefreshExposure()');
    assert.equal(JSON.parse(asked()[0].options.body).total_contract_value_myr, '250000');
    assert.equal(page.el('tpCapGapMyr').textContent, 'RM 1.5M');
    page.el('tpContractValue').value = 'about 5';
    await page.run('tpRefreshExposure()');
    page.el('tpContractValue').value = '5';
    await audit('selection');  // one clause says nothing about the whole contract
    assert.equal(asked().length, 1);
    assert.equal(page.el('tpCapGapMyr').textContent, '—');
  },

  async 'markup in a contract is shown as text'() {
    const text = "x' <img src=x onerror=alert(1)> \"y\"";
    const nasty = { ...FINDING, category: text, rationale: text, clause_id: text, recommended_redline: text, source: { start: 0, end: 5, edits: [{ start: 0, end: 5, new_text: text }] } };
    const { shown, audit } = await open({ answers: { '/compliance/stream': stream({ ...AUDIT, findings: [nasty] }) } });
    await audit('document');
    assert.doesNotMatch(shown(), /<img/);
  }
};

(async () => {
  for (const [name, test] of Object.entries(tests)) {
    try {
      await test();
    } catch (err) {
      console.error(`FAILED: ${name}\n${err.stack}`);
      process.exitCode = 1;
    }
  }
})();
