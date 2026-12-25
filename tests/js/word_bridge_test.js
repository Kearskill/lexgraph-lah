// The add-in changes exactly the words that were checked, or nothing at all.
'use strict';

const assert = require('node:assert/strict');
const { openPage } = require('./page.js');
const { openWord } = require('./word.js');

const [, , ...scripts] = process.argv;
const LATE = '5.1 The Vendor reports a data breach within 10 days of discovery. It keeps a register.';

/** Opens the add-in in a document. */
async function open(paragraphs, options) {
  const word = openWord(paragraphs, options);
  const { page } = openPage(scripts, undefined, word.globals);
  const bridge = page.LexGraphWordBridge;
  assert.equal((await bridge.init()).host, 'word');
  return { word, bridge };
}

/** A change to some words of the text, with positions counted as the server does. */
function edit(checked, old, text, nth = 0) {
  let at = -1;
  for (let i = 0; i <= nth; i++) at = checked.text.indexOf(old, at + 1);
  assert.ok(at >= 0, `"${old}" is not in the text`);
  const start = Array.from(checked.text.slice(0, at)).length;
  return { start, end: start + Array.from(old).length, new_text: text };
}

const after = (checked, old, text) => {
  const { end } = edit(checked, old, '');
  return { start: end, end, new_text: text };
};

const refuses = (promise, why) => assert.rejects(promise, err => why.test(err.message) || assert.fail(err.message));

const tests = {
  async 'only the words of the change are replaced, and the change is tracked'() {
    const { word, bridge } = await open(['1. Pay within 10 days.', LATE, '2. Reply within 10 days.'], { mode: 'Off' });
    const checked = await bridge.read('document');
    assert.equal(checked.text, `1. Pay within 10 days.\n${LATE}\n2. Reply within 10 days.`);
    const res = await bridge.apply(checked, [edit(checked, '10 days', '24 hours', 1)]);
    assert.deepEqual([res.applied, res.reason], [true, '']);
    assert.deepEqual(word.shown(), [
      '1. Pay within 10 days.',
      LATE.replace('10 days', '[-10 days-][+24 hours+]'),
      '2. Reply within 10 days.'
    ]);
    assert.deepEqual([word.doc.modes, word.doc.mode], [['TrackAll', 'Off'], 'Off'], 'the setting is put back');
  },

  async 'the right one of several equal words in a paragraph is changed'() {
    const { word, bridge } = await open(['Pay in 5 days. Report in 5 days. Reply in 5 days.']);
    const checked = await bridge.read('document');
    await bridge.apply(checked, [edit(checked, '5 days', '1 day', 1)]);
    assert.deepEqual(word.shown(), ['Pay in 5 days. Report in [-5 days-][+1 day+]. Reply in 5 days.']);
  },

  async 'several changes in one paragraph, with an addition'() {
    const { word, bridge } = await open([LATE]);
    const checked = await bridge.read('document');
    await bridge.apply(checked, [
      edit(checked, '10 days', '24 hours'),
      edit(checked, 'It keeps a register.', ''),
      after(checked, 'register.', ' It helps.')
    ]);
    assert.deepEqual(word.shown(), [
      '5.1 The Vendor reports a data breach within [-10 days-][+24 hours+] of discovery. [-It keeps a register.-][+ It helps.+]'
    ]);
  },

  async 'a long sentence is replaced as a whole'() {
    const long = `The Vendor ${'may do what it likes and '.repeat(20)}bears no liability.`;
    const { word, bridge } = await open([`1. Fees. ${long} The end.`]);
    const checked = await bridge.read('document');
    await bridge.apply(checked, [edit(checked, long, 'The Vendor is liable.')]);
    assert.deepEqual(word.shown(), [`1. Fees. [-${long}-][+The Vendor is liable.+] The end.`]);
  },

  async 'wording for a list goes in a paragraph of its own, without a number'() {
    const { word, bridge } = await open([
      { text: 'The Vendor may:', label: '7.' }, { text: 'sell the data; and', label: '(a)' }, { text: 'host it.', label: '(b)' }, 'End.', 'x', 'End.'
    ]);
    const checked = await bridge.read('document');
    assert.equal(checked.text, '7. The Vendor may:\n(a) sell the data; and\n(b) host it.\nEnd.\nx\nEnd.');
    await bridge.apply(checked, [edit(checked, 'sell the data', '[not used]'), after(checked, 'host it.', '\nData is not sold.')]);
    assert.deepEqual(word.shown(), [
      '7. The Vendor may:', '(a) [-sell the data-][+[not used]+]; and', '(b) host it.', '[+Data is not sold.+]', 'End.', 'x', 'End.'
    ]);
    // Paragraphs below the new one are still found, also when there are two alike.
    await bridge.apply(checked, [edit(checked, 'End', 'Law of Malaysia', 1)]);
    assert.deepEqual(word.shown().slice(4), ['End.', 'x', '[-End-][+Law of Malaysia+].']);
  },

  async 'a paragraph that was changed after the check is left alone'() {
    const { word, bridge } = await open([LATE]);
    const checked = await bridge.read('document');
    word.doc.paragraphs[0].chars.splice(4, 3);
    const before = word.shown();
    await refuses(bridge.apply(checked, [edit(checked, '10 days', '24 hours')]), /has changed since the check/);
    assert.deepEqual([word.shown(), word.doc.modes], [before, []]);
  },

  async 'a paragraph that moved is found again, unless it is there twice'() {
    const { word, bridge } = await open(['A.', LATE, 'B.']);
    const checked = await bridge.read('document');
    const [first] = word.doc.paragraphs;
    word.doc.paragraphs.unshift({ ...first, chars: [...'New.'].map(c => ({ c, kind: 'same' })) });
    await bridge.apply(checked, [edit(checked, '10 days', '24 hours')]);
    assert.match(word.shown()[2], /\[-10 days-\]/);

    const twice = await open(['A.', LATE, 'B.']);
    const again = await twice.bridge.read('document');
    const copy = twice.word.doc.paragraphs[1];
    twice.word.doc.paragraphs.splice(0, 1, { ...copy, chars: [...copy.chars] }, { ...first });
    await refuses(twice.bridge.apply(again, [edit(again, '10 days', '24 hours')]), /more than once/);
  },

  async 'a change is made once, and again after an undo'() {
    const { word, bridge } = await open([LATE]);
    const checked = await bridge.read('document');
    const change = [edit(checked, '10 days', '24 hours')];
    await bridge.apply(checked, change);
    const once = word.shown();
    assert.match((await bridge.apply(checked, change)).reason, /already in the contract/);
    assert.deepEqual(word.shown(), once);
    await refuses(bridge.apply(checked, [edit(checked, 'within 10', 'in 1')]), /already changed for another/);

    const { chars } = word.doc.paragraphs[0];
    word.doc.paragraphs[0].chars = chars.filter(x => x.kind !== 'ins').map(x => ({ ...x, kind: 'same' }));
    await bridge.apply(checked, change);
    assert.deepEqual(word.shown(), once);
  },

  async 'a second change in a paragraph that was changed before'() {
    const { word, bridge } = await open([LATE]);
    const checked = await bridge.read('document');
    await bridge.apply(checked, [edit(checked, '10 days', '24 hours')]);
    await bridge.apply(checked, [edit(checked, 'a register', 'a register of breaches')]);
    assert.deepEqual(word.shown(), [
      '5.1 The Vendor reports a data breach within [-10 days-][+24 hours+] of discovery. It keeps [-a register-][+a register of breaches+].'
    ]);
  },

  async 'the text is read as if pending changes were accepted, and they stay'() {
    const { word, bridge } = await open(['Report within [-24 hours-][+10 days+] of discovery. Keep [-no -]a register.']);
    const checked = await bridge.read('document');
    assert.equal(checked.text, 'Report within 10 days of discovery. Keep a register.');
    await refuses(bridge.apply(checked, [edit(checked, '10 days', '24 hours')]), /pending changes/);
    await refuses(bridge.apply(checked, [edit(checked, 'Keep a register', 'Keep it')]), /cannot be changed safely/);
    await bridge.apply(checked, [edit(checked, 'discovery', 'finding out')]);
    assert.deepEqual(word.shown(), [
      'Report within [-24 hours-][+10 days+] of [-discovery-][+finding out+]. Keep [-no -]a register.'
    ]);
  },

  async 'the selection is the paragraphs it touches, also when others say the same'() {
    const { word, bridge } = await open(['Same.', 'x', 'Same.', LATE]);
    word.select(2);
    const checked = await bridge.read('selection');
    assert.equal(checked.text, 'Same.');
    await bridge.apply(checked, [edit(checked, 'Same', 'Other')]);
    assert.deepEqual(word.shown().slice(0, 3), ['Same.', 'x', '[-Same-][+Other+].']);
    word.select(2, 3);
    assert.equal(await bridge.selection(), `SameOther.\n${LATE}`);
    word.select(1);
    assert.equal((await bridge.read('selection')).text, 'x');
  },

  async 'nothing selected gives no text'() {
    const { word, bridge } = await open(['', LATE]);
    word.select(0);
    assert.equal((await bridge.read('selection')).text, '');
  },

  async 'text outside the body can be checked but not changed'() {
    const { word, bridge } = await open(['Body.', { text: LATE, outside: true }]);
    word.select(1);
    const checked = await bridge.read('selection');
    assert.equal(checked.text, LATE);
    await refuses(bridge.apply(checked, [edit(checked, '10 days', '24 hours')]), /header, footnote or text box/);
  },

  async 'without change tracking nothing is changed'() {
    const { word, bridge } = await open([LATE], { api: '1.3' });
    const checked = await bridge.read('document');
    assert.equal(checked.text, LATE);
    const change = edit(checked, '10 days', '24 hours');
    await refuses(bridge.apply(checked, [change]), /track changes/);
    await refuses(bridge.comment(checked, change, 'Late.'), /track changes/);
    await refuses(bridge.insertClause({ text: 'New.' }), /track changes/);
    assert.deepEqual(word.shown(), [LATE]);
  },

  async 'the tracking setting is put back when Word refuses'() {
    const { word, bridge } = await open([LATE], { mode: 'TrackMineOnly', refuses: true });
    const checked = await bridge.read('document');
    await refuses(bridge.apply(checked, [edit(checked, '10 days', '24 hours')]), /did not accept this: AccessDenied/);
    assert.equal(word.doc.mode, 'TrackMineOnly');
    assert.deepEqual(word.shown(), [LATE]);
  },

  async 'comments go on the words, before and after the change'() {
    const { word, bridge } = await open([LATE]);
    const checked = await bridge.read('document');
    const change = edit(checked, '10 days', '24 hours');
    await bridge.comment(checked, change, 'Late.');
    await bridge.apply(checked, [change]);
    await bridge.comment(checked, change, 'Now right.');
    const sentence = edit(checked, LATE.split('. ')[0], '');
    await bridge.comment(checked, sentence, 'On the sentence.');
    assert.deepEqual(word.doc.comments, [
      { on: '10 days', words: 'Late.' },
      { on: '24 hours', words: 'Now right.' },
      { on: '24 hours', words: 'On the sentence.' }
    ]);
  },

  async 'a comment goes on the paragraph when its words cannot be found in one piece'() {
    const { word, bridge } = await open(['Fees are [-not -]paid.']);
    const checked = await bridge.read('document');
    await bridge.comment(checked, edit(checked, 'are paid', ''), 'When?');
    assert.deepEqual(word.doc.comments, [{ on: 'Fees are paid.', words: 'When?' }]);
  },

  async 'the user is told when Word made something else of a change'() {
    const { word, bridge } = await open([LATE], { corrects: ['hours', 'Hours'] });
    const checked = await bridge.read('document');
    const res = await bridge.apply(checked, [edit(checked, '10 days', '24 hours')]);
    assert.match(word.shown()[0], /24 Hours/);
    assert.match(res.reason, /look at the change/);
  },

  async 'a change over several paragraphs is left to the user, a comment is not'() {
    const { word, bridge } = await open(['One.', 'Two.']);
    const checked = await bridge.read('document');
    await refuses(bridge.apply(checked, [edit(checked, 'One.\nTwo.', 'Three.')]), /more than one paragraph/);
    await bridge.comment(checked, edit(checked, 'One.\nTwo.', ''), 'Both.');
    assert.deepEqual(word.doc.comments, [{ on: 'One.', words: 'Both.' }]);
  },

  async 'masked personal data is put back, and a mask is never written'() {
    const { word, bridge } = await open(['Ali, 900101-14-5678, may sell the data.']);
    const checked = await bridge.read('document');
    const change = [edit(checked, 'Ali, 900101-14-5678, may sell', 'Ali, [MYKAD_01], may not sell')];
    await refuses(bridge.apply(checked, change, {}), /masked personal data/);
    await bridge.apply(checked, change, { '[MYKAD_01]': '900101-14-5678' });
    assert.match(word.shown()[0], /\+Ali, 900101-14-5678, may not sell\+/);
  },

  async 'line breaks, tabs, carets and wide characters keep their places'() {
    const { word, bridge } = await open(['𝒳 ^ Fees\tare\u000bRM 5. 😀 Pay in 10 days.']);
    const checked = await bridge.read('document');
    assert.equal(checked.text, '𝒳 ^ Fees\tare\nRM 5. 😀 Pay in 10 days.');
    await bridge.apply(checked, [edit(checked, '^ Fees\tare\nRM 5', 'No fees'), edit(checked, '10 days', '1 day')]);
    assert.deepEqual(word.shown(), ['𝒳 [-^ Fees\tare\u000bRM 5-][+No fees+]. 😀 Pay in [-10 days-][+1 day+].']);
  },

  async 'a clause from the library goes below the selection, not into a table'() {
    const { word, bridge } = await open([{ text: 'One.', label: '1.' }, { text: 'Cell', table: 1 }, 'Two.']);
    await bridge.insertClause({ text: 'New clause.\nSecond line.' });
    assert.deepEqual(word.shown(), ['1. One.', '[+New clause.+]', '[+Second line.+]', 'Cell', 'Two.']);
    word.select(3);
    await refuses(bridge.insertClause({ text: 'New.' }), /outside the table/);
  },

  async 'outside Word there is only a demo text'() {
    for (const globals of [{}, { Office: { onReady: async () => ({ host: null }) } }]) {
      const { page } = openPage(scripts, undefined, globals);
      const bridge = page.LexGraphWordBridge;
      assert.equal((await bridge.init()).host, 'demo');
      const checked = await bridge.read('document');
      const change = [edit(checked, '10 calendar days', '24 hours')];
      assert.equal((await bridge.apply(checked, change)).applied, true);
      assert.match(await bridge.selection(), /within 24 hours of confirmation/);
      assert.equal((await bridge.apply(checked, change)).applied, false);
    }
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
