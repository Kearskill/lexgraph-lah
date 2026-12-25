// The workbench must never show an all-clear when a check did not run.
'use strict';

const assert = require('node:assert/strict');
const { openPage } = require('./page.js');

const script = process.argv[2];
const FINDING = {
  clause_id: 'SEC-5', category: 'Data Breach Notification', severity: 'HIGH',
  exact_quote: 'Notify within 10 days.', recommended_redline: 'Notify within 24 hours.',
  rationale: 'Too late.', edits: [{ start: 14, end: 21, new_text: '24 hours', fixes: {} }]
};
const AUDIT = {
  document_id: 'DOC', reference_date: '2026-12-25', overall_risk: 'HIGH', findings: [FINDING],
  active_statutes: [], telemetry: {}, territorial_scope: 'All Malaysia'
};

async function open(answers) {
  const page = openPage(script, url => {
    const key = Object.keys(answers).find(k => url.startsWith(k));
    return key ? answers[key] : { body: {} };
  });
  await page.settled();  // the page runs a check of its own when it opens
  return page;
}

const tests = {
  async 'a refused check is not an all-clear'() {
    for (const [status, detail] of [[429, 'Too many requests'], [401, 'Unknown key'],
      [422, [{ loc: ['body', 'raw_text'], msg: 'too short' }]], [500, undefined]]) {
      for (const [call, url] of [['runComplianceAudit()', '/compliance/check'],
        ['runSseComplianceStream()', '/compliance/stream'], ['runPdpaScan()', '/api/v1/compliance/scan']]) {
        const page = await open({ [url]: { status, body: detail === undefined ? 'oops' : { detail } } });
        page.el('overallRiskBadge').textContent = 'LOW RISK — NO CONFLICT FOUND';
        await page.run(call);
        assert.equal(page.el('overallRiskBadge').textContent, 'NOT CHECKED', `${call} ${status}`);
        const why = page.el('findingsContainer').innerHTML;
        assert.match(why, status === 500 ? /error 500/ : /Too many|Unknown key|raw_text: too short/);
        assert.equal(page.run('LAST_RESPONSE'), null);
      }
    }
  },

  async 'a broken-off stream is not an all-clear'() {
    const page = await open({ '/compliance/stream': { body: 'event: node_update\ndata: {"node": "x"}\n\n' } });
    await page.run('runSseComplianceStream()');
    assert.equal(page.el('overallRiskBadge').textContent, 'NOT CHECKED');
  },

  async 'a finished check shows its verdict'() {
    const page = await open({ '/compliance/check': { body: AUDIT } });
    await page.run('runComplianceAudit()');
    assert.equal(page.el('overallRiskBadge').textContent, 'HIGH RISK — BREACH');
  },

  async 'the laws of a sample are not used for a text of one\'s own'() {
    const page = await open({ '/compliance/check': { body: { ...AUDIT, regimes: ['ACT_872', 'ACT_378'] } } });
    const laws = () => page.run('CURRENT_REGIMES.join()');
    page.run("SAMPLE_TEXT = 'the sample'; CURRENT_REGIMES = ['ACT_709']");
    page.el('rawTextInput').value = 'the sample ';
    page.run('onOwnText()');
    assert.equal(laws(), 'ACT_709');
    page.el('rawTextInput').value = 'my own contract';
    page.run('onOwnText()');
    assert.equal(laws(), '');
    assert.equal(page.el('activeRegimesLabel').textContent, 'All that fit the text');
    await page.run('runComplianceAudit()');
    const sent = JSON.parse(page.requests.findLast(r => r.url.startsWith('/compliance/check')).options.body);
    assert.deepEqual(sent.regimes, []);
    assert.equal(page.run('regimesInUse().join()'), 'ACT_872,ACT_378');
    await page.run("toggleRegime('ACT_53')");
    page.run('onOwnText()');
    assert.equal(laws(), 'ACT_53', 'a law that was picked stays');
  },

  async 'an id cannot break out of the script of a button'() {
    const evil = `'");STOLEN.push(1);("'\\ &#39; <b>`;
    const finding = { ...FINDING, violated_statute_ids: [evil], source_span_ids: [evil] };
    const page = await open({ '/compliance/check': { body: { ...AUDIT, findings: [finding] } } });
    await page.run('runComplianceAudit()');
    const html = page.el('findingsContainer').children.at(-1).innerHTML;
    assert.doesNotMatch(html, /<b>/);
    page.run('var STOLEN = [], SEEN = []; inspectFindingInDrawer = (...given) => SEEN.push(given);');
    for (const [, script] of html.matchAll(/onclick="(inspectFindingInDrawer[^"]*)"/g)) {
      // What a browser does with an attribute before it runs it.
      page.run(script.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>').replace(/&amp;/g, '&'));
    }
    assert.equal(page.run('JSON.stringify(SEEN)'), JSON.stringify([[0, evil], [0]]));
    assert.equal(page.run('STOLEN.length'), 0);
  },

  async 'an error is never saved as a Word file'() {
    const page = await open({
      '/compliance/check': { body: AUDIT },
      '/compliance/export-docx': { status: 422, body: { detail: 'No text' } }
    });
    await page.run('runComplianceAudit()');
    await page.run('downloadRedlineDocx()');
    assert.equal(page.saved.length, 0);
  },

  async 'the Word file follows what counsel decided'() {
    const page = await open({
      '/compliance/check': { body: { ...AUDIT, findings: [FINDING, { ...FINDING, clause_id: 'SEC-6' }] } },
      '/api/v1/hitl/reviews': { body: { review_id: 'R', decision: 'D', attestation_manifest_id: 'A' } }
    });
    await page.run('runComplianceAudit()');
    page.el('hitlModifiedText_0').value = 'Notify within 12 hours.';
    await page.run("submitHitlReview(0, 'MODIFY_REDLINE')");
    await page.run("submitHitlReview(1, 'REJECT_FALSE_POSITIVE')");
    await page.run('downloadRedlineDocx()');
    const sent = JSON.parse(page.requests.at(-1).options.body).findings;
    assert.deepEqual(sent.map(f => [f.clause_id, f.recommended_redline, f.edits]),
      [['SEC-5', 'Notify within 12 hours.', null]]);
    assert.equal(page.saved.length, 1);
  },

  async 'a comment that only asks for something is answered with a comment'() {
    const delta = { clause_id: 'COMMENT-6', classification: 'COMMENT_CONFLICT', suggested_disposition: 'ESCALATE_COMMENT_ONLY' };
    const page = await open({ '/api/v1/negotiation/diff-docx': { body: { overall_risk: 'HIGH', clause_deltas: [delta] } } });
    await page.run('runCounterpartyDiff()');
    assert.equal(page.run("NEG_DISPOSITIONS['COMMENT-6']"), 'ESCALATE_COMMENT_ONLY');
    const refused = await open({ '/api/v1/negotiation/diff-docx': { status: 400, body: { detail: 'Not a Word file' } } });
    await refused.run('runCounterpartyDiff()');
    assert.equal(refused.el('negOverallRisk').textContent, 'NOT CHECKED');
    assert.match(refused.el('negDeltasContainer').innerHTML, /Not a Word file/);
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
  process.exit(process.exitCode ?? 0);
})();
