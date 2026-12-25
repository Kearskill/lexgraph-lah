/* ==========================================================================
   LexGraphWordBridge — the pane's only way to read and change the contract.
   Works in Word (Office.js), in the simulator page, and with a demo clause elsewhere.

   The pane remembers the text that was checked, paragraph by paragraph. Before it changes
   anything, it finds the same paragraph again and compares every character. When the text
   is not what was checked, it refuses and says why, and the contract stays as it is.
   ========================================================================== */
(function initLexGraphWordBridge(globalScope) {
  'use strict';

  // Word looks for at most 255 characters at a time.
  const LONGEST_SEARCH = 100;
  // How many requests go to Word in one batch.
  const BATCH = 500;
  const NO_TRACKING =
    'This version of Word does not let add-ins track changes or add comments. ' +
    'Copy the wording into the contract yourself.';

  /** A reason to leave the contract alone, in words for the user. */
  class Refusal extends Error {}

  /* ------------------------------------------------------------------ the text checked */

  // One character for each character in Word, so that positions stay the same. Word ends a
  // paragraph or a table cell with \r or \u0007 and writes a line break as \u000b.
  const plain = text =>
    String(text || '')
      .replace(/[\r\n\u0007]+$/, '')
      .replace(/[\r\u000b\u000c\u2028\u2029]/g, '\n')
      .replace(/[\u0000-\u0008\u000e-\u001f]/g, ' ');

  const inOrder = changes => [...changes].sort((a, b) => a.from - b.from || a.to - b.to);

  /** The changes with their places in the text after all of them. */
  function placed(changes) {
    let shift = 0;
    return inOrder(changes).map(change => {
      const start = change.from + shift;
      shift += change.text.length - (change.to - change.from);
      return { ...change, start, end: start + change.text.length, shift };
    });
  }

  function changed(text, changes) {
    return inOrder(changes)
      .reverse()
      .reduce((t, c) => t.slice(0, c.from) + c.text + t.slice(c.to), text);
  }

  /** Where a position in the checked paragraph is after changes. */
  function moved(at, changes, isEnd) {
    let shift = 0;
    for (const change of placed(changes)) {
      if (change.to <= at && !(isEnd && change.from === at)) shift = change.shift;
      else if (change.from < at) return isEnd ? change.end : change.start;
      else break;
    }
    return at + shift;
  }

  /** Turns positions counted in whole characters into positions in a JavaScript string. */
  function toUnits(text) {
    const wide = [];
    for (const m of text.matchAll(/[\ud800-\udbff][\udc00-\udfff]/g)) wide.push(m.index - wide.length);
    return at => at + wide.filter(w => w < at).length;
  }

  /** One paragraph as it was checked, and what the pane has done to it since. */
  class CheckedParagraph {
    constructor({ text, label, ref }, start) {
      Object.assign(this, { text, label: label || '', ref, start });
      // Each state is a list of changes. After an undo in Word an earlier one holds again.
      this.states = [[]];
    }

    /** The changes made so far, or undefined when the paragraph now says something else. */
    stateOf(present) {
      return [...this.states].reverse().find(state => changed(this.text, state) === present);
    }

    remember(state, changes) {
      this.states = [...this.states.slice(0, this.states.indexOf(state) + 1), [...state, ...changes]];
    }
  }

  /** The text that was sent for checking, and the paragraphs it came from. */
  class CheckedText {
    constructor(paragraphs) {
      this.text = '';
      this.paragraphs = paragraphs.map((p, n) => {
        this.text += (n ? '\n' : '') + (p.label ? `${p.label} ` : '');
        const paragraph = new CheckedParagraph(p, this.text.length);
        this.text += p.text;
        return paragraph;
      });
      this._units = toUnits(this.text);
    }

    /** The words between two positions as the server counts them. */
    words({ start, end }) {
      return this.text.slice(this._units(start), this._units(end));
    }

    /** The paragraph where a stretch of the text starts, and the part of the stretch in it. */
    at(start, end) {
      const [from, to] = [this._units(start), this._units(end)];
      const paragraph = [...this.paragraphs].reverse().find(p => p.start - (p.label ? p.label.length + 1 : 0) <= from);
      if (!paragraph) return null;
      const length = paragraph.text.length;
      const within = at => Math.max(0, Math.min(length, at - paragraph.start));
      return {
        paragraph,
        from: within(from),
        to: within(to),
        whole: from >= paragraph.start && to <= paragraph.start + length
      };
    }

    /** The changes of a finding, sorted by paragraph. */
    changes(edits, fill) {
      const out = new Map();
      for (const edit of edits) {
        const spot = this.at(edit.start, edit.end);
        if (!spot || !spot.whole) {
          throw new Refusal(
            'This change covers more than one paragraph. Make it by hand, or use the exported Word file.'
          );
        }
        const words = fill(edit.new_text);
        const below = edit.start === edit.end && words.startsWith('\n');
        const change = {
          from: spot.from,
          to: spot.to,
          text: below ? '' : words.replace(/\n/g, ' '),
          below: below ? words.slice(1) : ''
        };
        out.set(spot.paragraph, [...(out.get(spot.paragraph) || []), change]);
      }
      return out;
    }
  }

  const same = (a, b) =>
    a.from === b.from && a.to === b.to && a.below === b.below && (Boolean(a.below) || a.text === b.text);

  /** What is still to be done of some changes, given those made before. */
  function stillToDo(state, changes) {
    const open = changes.filter(change => !state.some(done => same(done, change)));
    for (const change of open) {
      if (state.some(done => done.from < change.to && change.from < done.to)) {
        throw new Refusal('These words were already changed for another finding. Check the contract again.');
      }
    }
    return open;
  }

  /** Puts personal data back in the place of its masks, such as [MYKAD_01]. */
  function filler(values) {
    return text => {
      let out = String(text || '');
      for (const [mask, value] of Object.entries(values || {})) out = out.split(mask).join(value);
      if (/\[[A-Z][A-Z_]*_\d+\]|<MY_[A-Z_]+_\d+>/.test(out)) {
        throw new Refusal('The wording contains masked personal data. Make this change by hand.');
      }
      return out;
    };
  }

  /* --------------------------------------------------------------------------- Word */

  const forSearch = words => words.replace(/\^/g, '^^').replace(/\t/g, '^t').replace(/\n/g, '^l');
  // Bullets say nothing, but "5.1" and "(a)" belong to the clause.
  const isNumber = label => /[0-9A-Za-z]/.test(label) && label !== 'o' && label.length <= 30;

  const wordHost = {
    name: 'word',

    tracks() {
      try {
        return Boolean(globalScope.Office.context.requirements.isSetSupported('WordApi', '1.4'));
      } catch (_) {
        return false;
      }
    },

    async run(work) {
      try {
        return await globalScope.Word.run(work);
      } catch (err) {
        if (err instanceof Refusal) throw err;
        throw new Refusal(`Word did not accept this: ${(err && err.message) || err}`);
      }
    },

    /** Asks Word something about each item, in batches. */
    async ask(context, items, question) {
      const out = [];
      for (let i = 0; i < items.length; i += BATCH) {
        out.push(...items.slice(i, i + BATCH).map(question));
        await context.sync();
      }
      return out;
    },

    /** The words of paragraphs with every pending change accepted. */
    async textsOf(context, items) {
      if (!this.tracks()) return items.map(p => plain(p.text));
      const said = await this.ask(context, items, p => p.getReviewedText('Current'));
      return said.map(result => plain(result.value));
    },

    async read(scope) {
      return this.run(async context => {
        const all = context.document.body.paragraphs;
        all.load('text,isListItem');
        const chosen = scope === 'selection' ? context.document.getSelection().paragraphs : null;
        if (chosen) chosen.load('text');
        await context.sync();

        let first = 0;
        let items = all.items;
        if (chosen) {
          first = await this.indexOf(context, all.items, chosen.items);
          items = first < 0 ? chosen.items : all.items.slice(first, first + chosen.items.length);
        }
        const texts = await this.textsOf(context, items);
        const numbered = new Set(first < 0 ? [] : items.filter(p => p.isListItem));
        await this.ask(context, [...numbered], p => p.listItem.load('listString'));
        return items
          .map((p, i) => ({
            text: texts[i],
            label: numbered.has(p) && isNumber(p.listItem.listString) ? p.listItem.listString : '',
            // A header, footnote or text box can be checked, but not changed from here.
            ref: first < 0 ? -1 : first + i
          }))
          .filter(p => p.text.trim());
      });
    },

    async selection() {
      return this.run(async context => {
        const chosen = context.document.getSelection().paragraphs;
        chosen.load('text');
        await context.sync();
        return chosen.items.map(p => plain(p.text)).join('\n');
      });
    },

    /** Where in the document the selected paragraphs start; -1 when they are not in its body. */
    async indexOf(context, all, chosen) {
      const texts = all.map(p => p.text);
      const starts = texts
        .map((_, i) => i)
        .filter(i => chosen.length && chosen.every((p, n) => texts[i + n] === p.text));
      if (starts.length < 2) return starts.length ? starts[0] : -1;
      const here = chosen[0].getRange();
      const where = starts.map(i => all[i].getRange().compareLocationWith(here));
      await context.sync();
      const n = where.findIndex(result => result.value === 'Equal');
      return n < 0 ? -1 : starts[n];
    },

    /** Finds a checked paragraph again, even when others were added or removed above it. */
    async open(context, paragraph) {
      if (paragraph.ref < 0) {
        throw new Refusal('This text is in a header, footnote or text box. Make the change there by hand.');
      }
      const all = context.document.body.paragraphs;
      all.load('text');
      await context.sync();
      const opened = (item, present) => ({ item, present, state: paragraph.stateOf(present) });
      const here = all.items[paragraph.ref];
      if (here) {
        const [present] = await this.textsOf(context, [here]);
        if (paragraph.stateOf(present)) return opened(here, present);
      }
      const texts = await this.textsOf(context, all.items);
      const found = texts.map((_, i) => i).filter(i => paragraph.stateOf(texts[i]));
      if (found.length !== 1) {
        throw new Refusal(
          found.length
            ? 'The contract has changed since the check, and this text is in it more than once. Check it again.'
            : 'This paragraph has changed since the check. Check it again.'
        );
      }
      [paragraph.ref] = found;
      return opened(all.items[found[0]], texts[found[0]]);
    },

    /** The range of some words, given where they are in the paragraph. Null when unsure. */
    async rangeOf(context, { item, present }, from, to) {
      const begin = item.getRange('Start');
      const spot = async (start, end) => {
        const found = item.search(forSearch(present.slice(start, end)), { matchCase: true });
        found.load('text');
        await context.sync();
        const before = await this.ask(context, found.items, range =>
          begin.expandTo(range.getRange('Start')).getReviewedText('Current')
        );
        const n = before.findIndex(result => plain(result.value) === plain(present.slice(0, start)));
        return n < 0 ? null : found.items[n];
      };
      const head = await spot(from, Math.min(to, from + LONGEST_SEARCH));
      const tail = to - from <= LONGEST_SEARCH ? head : await spot(to - LONGEST_SEARCH, to);
      if (!head || !tail) return null;
      const range = head === tail ? head : head.expandTo(tail);
      const said = range.getReviewedText('Current');
      await context.sync();
      return plain(said.value) === plain(present.slice(from, to)) ? range : null;
    },

    /** Works out how to make a change before anything is changed. */
    async prepare(context, opened, change) {
      const { item } = opened;
      if (change.below) {
        return () => {
          const added = item.insertParagraph(change.below, 'After');
          if (opened.numbered) added.detachFromList();
        };
      }
      // An addition goes to the end of the words before it, so that it looks like them.
      const from = change.from < change.to ? change.from : Math.max(0, change.from - 40);
      const range = from < change.to ? await this.rangeOf(context, opened, from, change.to) : null;
      if (!range) {
        throw new Refusal('These words cannot be changed safely from here. Make the change by hand.');
      }
      if (change.from < change.to) {
        const before = range.getReviewedText('Original');
        await context.sync();
        if (plain(before.value) !== plain(opened.present.slice(change.from, change.to))) {
          throw new Refusal('These words have pending changes. Accept or reject them first.');
        }
        return () => (change.text ? range.insertText(change.text, 'Replace') : range.delete());
      }
      return () => range.insertText(change.text, 'End');
    },

    /** Runs some work with change tracking on, and then puts the setting back. */
    async tracked(context, work) {
      const doc = context.document;
      doc.load('changeTrackingMode');
      await context.sync();
      const before = doc.changeTrackingMode;
      doc.changeTrackingMode = 'TrackAll';
      await context.sync();
      try {
        work();
        await context.sync();
      } finally {
        doc.changeTrackingMode = before;
        await context.sync();
      }
    },

    async change(wanted) {
      if (!this.tracks()) throw new Refusal(NO_TRACKING);
      return this.run(async context => {
        const steps = [];
        const done = [];
        for (const [paragraph, changes] of wanted) {
          const opened = await this.open(context, paragraph);
          opened.numbered = Boolean(paragraph.label);
          const { state } = opened;
          const open = stillToDo(state, changes);
          for (const change of inOrder(open).reverse()) {
            const now = { ...change, from: moved(change.from, state, false), to: moved(change.to, state, true) };
            if (now.to < now.from) now.to = now.from;
            steps.push(await this.prepare(context, opened, now));
          }
          if (open.length) done.push({ paragraph, state, open, item: opened.item });
        }
        if (!steps.length) return { applied: false, reason: 'This change is already in the contract.' };
        await this.tracked(context, () => steps.forEach(step => step()));

        let asPlanned = true;
        for (const { paragraph, state, open, item } of done) {
          paragraph.remember(state, open);
          const [present] = await this.textsOf(context, [item]);
          asPlanned = asPlanned && Boolean(paragraph.stateOf(present));
        }
        return {
          applied: true,
          paragraphsAdded: done.flatMap(d => d.open.filter(c => c.below).map(() => d.paragraph)),
          reason: asPlanned ? '' : 'Please look at the change in the contract: it may not be complete.'
        };
      });
    },

    async comment({ paragraph, from, to }, words) {
      if (!this.tracks()) throw new Refusal(NO_TRACKING);
      return this.run(async context => {
        const opened = await this.open(context, paragraph);
        const { state, item } = opened;
        // After a change the old words are gone, so the comment goes on the new ones.
        const stretches = [
          [moved(from, state, false), moved(to, state, true)],
          ...placed(state)
            .filter(c => c.text && c.from < to && from < c.to)
            .map(c => [c.start, c.end])
        ];
        let range = null;
        for (const [start, end] of stretches) {
          if (!range && start < end) range = await this.rangeOf(context, opened, start, end);
        }
        (range || item.getRange('Content')).insertComment(words);
        await context.sync();
        return { inserted: true };
      });
    },

    async insertClause({ text }) {
      if (!this.tracks()) throw new Refusal(NO_TRACKING);
      return this.run(async context => {
        const last = context.document.getSelection().paragraphs.getLast();
        last.load('tableNestingLevel,isListItem');
        await context.sync();
        if (last.tableNestingLevel > 0) {
          throw new Refusal('Click into the text outside the table, where the clause should go.');
        }
        await this.tracked(context, () => {
          for (const line of text.split('\n').reverse()) {
            const added = last.insertParagraph(line, 'After');
            if (last.isListItem) added.detachFromList();
          }
        });
        return { inserted: true };
      });
    },

    async watch(onChange) {
      const doc = globalScope.Office.context.document;
      doc.addHandlerAsync(globalScope.Office.EventType.DocumentSelectionChanged, onChange);
    }
  };

  /* ------------------------------------------------- simulator page and demo clause */

  const DEMO_CLAUSES = [
    {
      ref: 'Clause 5.1',
      text: 'Clause 5.1 Personal Data Breach Notification: The Data Processor (contact DPO Ali Bin Abu, NRIC 900101-14-5678, dpo@vendor-example.my) shall notify the Data Controller of any personal data breach within 10 calendar days of confirmation.'
    }
  ];

  /** Sends a request to the page around the pane, which must be ours. */
  function simulatorCall(type, payload) {
    const id = `rpc-${(simulatorCall.count = (simulatorCall.count || 0) + 1)}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => done(null, new Refusal('The simulator does not answer.')), 5000);
      const listen = evt => {
        const msg = evt.data;
        if (!isFromSimulator(evt) || msg.type !== 'LEXGRAPH_RPC_REPLY' || msg.requestId !== id) return;
        done(msg.payload, msg.payload && msg.payload.refused ? new Refusal(msg.payload.refused) : null);
      };
      const done = (value, error) => {
        clearTimeout(timer);
        globalScope.removeEventListener('message', listen);
        if (error) reject(error);
        else resolve(value);
      };
      globalScope.addEventListener('message', listen);
      globalScope.parent.postMessage(
        { source: 'lexgraph-taskpane', requestId: id, type, payload },
        globalScope.location.origin
      );
    });
  }

  const isFromSimulator = evt =>
    evt.source === globalScope.parent &&
    evt.origin === globalScope.location.origin &&
    Boolean(evt.data) &&
    evt.data.source === 'lexgraph-simulator-host';

  /** A host whose paragraphs are the clauses of a sample contract. */
  function sampleHost(name, call, watch) {
    const open = async paragraph => {
      const clauses = await call('LEXGRAPH_READ', { scope: 'document' });
      const clause = clauses.find(c => c.ref === paragraph.ref);
      const state = clause && paragraph.stateOf(clause.text);
      if (!state) throw new Refusal('This clause has changed since the check. Check it again.');
      return state;
    };
    return {
      name,
      watch,
      tracks: () => true,
      read: scope => call('LEXGRAPH_READ', { scope }),
      selection: async () => (await call('LEXGRAPH_READ', { scope: 'selection' })).map(c => c.text).join('\n'),
      async change(wanted) {
        let applied = false;
        for (const [paragraph, changes] of wanted) {
          const state = await open(paragraph);
          // A clause here has no paragraphs of its own, so a new one is a new line in it.
          const todo = stillToDo(state, changes).map(c => (c.below ? { ...c, text: `\n${c.below}` } : c));
          if (!todo.length) continue;
          await call('LEXGRAPH_CHANGE', {
            ref: paragraph.ref,
            changes: inOrder(todo).map(c => ({
              ...c,
              from: moved(c.from, state, false),
              to: Math.max(moved(c.from, state, false), moved(c.to, state, true))
            }))
          });
          paragraph.remember(state, todo);
          applied = true;
        }
        return { applied, paragraphsAdded: [], reason: applied ? '' : 'This change is already in the contract.' };
      },
      async comment({ paragraph }, words) {
        await call('LEXGRAPH_COMMENT', { ref: paragraph.ref, words });
        return { inserted: true };
      },
      async insertClause(clause) {
        await call('LEXGRAPH_INSERT_CLAUSE', clause);
        return { inserted: true };
      }
    };
  }

  const simulatorHost = sampleHost('simulator', simulatorCall, onChange => {
    globalScope.addEventListener('message', evt => {
      if (isFromSimulator(evt) && evt.data.type === 'LEXGRAPH_SELECTION_CHANGED') onChange();
    });
  });

  const demoHost = sampleHost(
    'demo',
    async (type, payload) => {
      if (type === 'LEXGRAPH_CHANGE') {
        const clause = DEMO_CLAUSES.find(c => c.ref === payload.ref);
        clause.text = changed(clause.text, payload.changes);
      }
      return DEMO_CLAUSES;
    },
    () => {}
  );

  /** In Word, `Office.onReady` names the host. It must be asked before anything else. */
  async function findHost() {
    if (new URLSearchParams(globalScope.location.search).get('simulator') === '1') {
      return globalScope.parent !== globalScope ? simulatorHost : demoHost;
    }
    if (globalScope.Office && typeof globalScope.Office.onReady === 'function') {
      const info = await globalScope.Office.onReady();
      if (info && info.host === 'Word' && globalScope.Word) return wordHost;
    }
    return demoHost;
  }

  /* ----------------------------------------------------------------- for the pane */

  let host = demoHost;

  globalScope.LexGraphWordBridge = {
    Refusal,

    /** Finds out where the pane runs. `onChange` is called when another clause is selected. */
    async init(onChange) {
      host = await findHost();
      if (onChange) await host.watch(onChange);
      return { host: host.name, tracksChanges: host.tracks() };
    },

    /** The words of the selected paragraphs, to show them. */
    async selection() {
      return (await host.selection()).trim();
    },

    /** Reads the selected paragraphs, or the document, as the text to check. */
    async read(scope) {
      return new CheckedText(await host.read(scope));
    },

    /** Makes the changes of a finding in the text that was checked, as tracked changes. */
    async apply(checked, edits, values) {
      const result = await host.change(checked.changes(edits, filler(values)));
      for (const added of result.paragraphsAdded || []) {
        for (const p of checked.paragraphs) if (p.ref > added.ref) p.ref += 1;
      }
      return result;
    },

    /** Adds a comment to the words of a finding. */
    async comment(checked, { start, end }, words, values) {
      const spot = checked.at(start, end);
      if (!spot) throw new Refusal('The words of this finding are not in the contract.');
      return host.comment(spot, filler(values)(words));
    },

    /** Adds a clause from the library below the selected paragraph. */
    async insertClause(clause) {
      return host.insertClause(clause);
    }
  };
})(window);
