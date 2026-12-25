// A small stand-in for Word's JavaScript API: just what the add-in uses, with Word's rules.
// Nothing happens before `context.sync()`, and reading what was not loaded is an error.
'use strict';

let nextId = 1;

/** `[-old-]` is a pending deletion and `[+new+]` a pending insertion by someone else. */
function charsOf(text) {
  const out = [];
  for (const m of text.matchAll(/\[-([\s\S]*?)-\]|\[\+([\s\S]*?)\+\]|([\s\S])/gu)) {
    const [kind, words] = m[1] !== undefined ? ['del', m[1]] : m[2] !== undefined ? ['ins', m[2]] : ['same', m[3]];
    for (const c of words.split('')) out.push({ c, kind });
  }
  return out;
}

const shownIn = version => char =>
  version === 'Current' ? char.kind !== 'del' : version === 'Original' ? char.kind !== 'ins' : true;

/**
 * A document. Each paragraph is a text or `{ text, label, table, outside }`. `outside` means
 * that it is in a footnote or header. `options`: `api` ("1.3"), `mode` of change tracking,
 * `refuses` every change, `corrects` typed words, as in `['hours', 'Hours']`.
 */
function openWord(paragraphs, options = {}) {
  const make = p => {
    const { text, label = '', table = 0, outside = false } = typeof p === 'string' ? { text: p } : p;
    return { id: nextId++, chars: charsOf(text), label, table, outside };
  };
  const doc = {
    paragraphs: paragraphs.map(make),
    comments: [],
    mode: options.mode || 'Off',
    modes: [],
    selected: [0, 0]
  };
  const inBody = () => doc.paragraphs.filter(p => !p.outside);

  /** A value that can only be read after the next sync. */
  function later(queue, read, name) {
    const result = {};
    let state = 'asked';
    let value;
    queue.push(() => {
      value = read();
      state = 'known';
    });
    Object.defineProperty(result, 'value', {
      get() {
        if (state !== 'known') throw new Error(`${name} was read before sync()`);
        return value;
      }
    });
    return result;
  }

  function context() {
    const queue = [];
    const loadable = (target, readers) => {
      const known = {};
      for (const name of Object.keys(readers)) {
        Object.defineProperty(target, name, {
          configurable: true,
          get() {
            if (!(name in known)) throw new Error(`PropertyNotLoaded: ${name}`);
            return known[name];
          }
        });
      }
      target.load = names => {
        queue.push(() => {
          for (const name of String(names).split(',').map(n => n.trim())) {
            if (name in readers) known[name] = readers[name]();
          }
          if ('items' in readers) known.items = readers.items(names);
        });
        return target;
      };
      return target;
    };

    // A range is a stretch of characters; `ends()` finds it when it is needed.
    function range(par, ends) {
      const chars = () => {
        const [from, to] = ends();
        return par().chars.slice(from, to);
      };
      const self = {
        ends,
        par,
        getRange(where = 'Whole') {
          if (where === 'Start') return range(par, () => [ends()[0], ends()[0]]);
          if (where === 'End') return range(par, () => [ends()[1], ends()[1]]);
          return range(par, ends);
        },
        expandTo: other => range(par, () => [Math.min(ends()[0], other.ends()[0]), Math.max(ends()[1], other.ends()[1])]),
        getReviewedText: version =>
          later(queue, () => chars().filter(shownIn(version)).map(x => x.c).join(''), 'getReviewedText'),
        compareLocationWith: other =>
          later(queue, () => (par() === other.par() && String(ends()) === String(other.ends()) ? 'Equal' : 'Unrelated'), 'compareLocationWith'),
        insertText(text, where) {
          queue.push(() => {
            if (options.refuses) throw new Error('AccessDenied');
            const [from, to] = ends();
            const p = par();
            const tracked = doc.mode !== 'Off';
            const typed = options.corrects ? text.replace(...options.corrects) : text;
            const added = typed.split('').map(c => ({ c, kind: tracked ? 'ins' : 'same' }));
            const old = p.chars.slice(from, to);
            if (where === 'Replace') {
              const kept = tracked ? old.filter(x => x.kind !== 'ins').map(x => ({ ...x, kind: 'del' })) : [];
              p.chars.splice(from, to - from, ...kept, ...added);
            } else if (where === 'End') p.chars.splice(to, 0, ...added);
            else throw new Error(`insertText ${where} is not supported here`);
          });
        },
        delete() {
          self.insertText('', 'Replace');
        },
        insertComment(words) {
          queue.push(() => {
            doc.comments.push({ on: chars().filter(shownIn('Current')).map(x => x.c).join(''), words });
          });
        }
      };
      return loadable(self, { text: () => chars().map(x => x.c).join('') });
    }

    const paragraph = p => {
      const whole = range(() => p, () => [0, p.chars.length]);
      const self = {
        getRange: where => whole.getRange(where),
        getReviewedText: version => whole.getReviewedText(version),
        search(words, { matchCase } = {}) {
          if (words.length > 255) throw new Error('SearchStringInvalidOrTooLong');
          if (!matchCase) throw new Error('the search must match the case');
          const wanted = words.replace(/\^(.)/g, (_, x) => ({ '^': '^', t: '\t', l: '\u000b' })[x]);
          return loadable({}, {
            items() {
              // Words with a pending deletion between them are not next to each other.
              const all = p.chars.map(x => x.c).join('');
              const found = [];
              for (let at = all.indexOf(wanted); at >= 0; at = all.indexOf(wanted, at + wanted.length)) {
                const end = at + wanted.length;
                found.push(range(() => p, () => [at, end]));
              }
              return found;
            }
          });
        },
        insertParagraph(text, where) {
          if (where !== 'After') throw new Error('only After is supported here');
          const added = make({ text: '' });
          queue.push(() => {
            if (options.refuses) throw new Error('AccessDenied');
            added.chars = text.split('').map(c => ({ c, kind: doc.mode !== 'Off' ? 'ins' : 'same' }));
            added.label = p.label ? '(new)' : '';
            doc.paragraphs.splice(doc.paragraphs.indexOf(p) + 1, 0, added);
          });
          return { detachFromList: () => queue.push(() => { added.label = ''; }) };
        },
        listItem: loadable({}, { listString: () => p.label })
      };
      return loadable(self, {
        text: () => p.chars.map(x => x.c).join(''),
        isListItem: () => Boolean(p.label),
        tableNestingLevel: () => p.table
      });
    };

    const collection = list => {
      const self = loadable({}, {
        items(names) {
          return list().map(p => {
            const proxy = paragraph(p);
            proxy.load(names);
            return proxy;
          });
        }
      });
      self.getLast = () => paragraph(list()[list().length - 1]);
      return self;
    };

    const document = loadable({
      body: { paragraphs: collection(inBody) },
      getSelection: () => ({
        paragraphs: collection(() => doc.paragraphs.slice(doc.selected[0], doc.selected[1] + 1))
      })
    }, { changeTrackingMode: () => doc.mode });
    const mode = Object.getOwnPropertyDescriptor(document, 'changeTrackingMode');
    Object.defineProperty(document, 'changeTrackingMode', {
      get: mode.get,
      set(value) {
        queue.push(() => {
          doc.mode = value;
          doc.modes.push(value);
        });
      }
    });

    return {
      document,
      async sync() {
        while (queue.length) queue.shift()();
      }
    };
  }

  const api = Number((options.api || '1.9').split('.')[1]);
  return {
    doc,
    /** The paragraphs with their tracked changes marked. */
    shown: () =>
      doc.paragraphs.map(p => {
        let out = '';
        for (let i = 0; i < p.chars.length; ) {
          const { kind } = p.chars[i];
          let words = '';
          while (i < p.chars.length && p.chars[i].kind === kind) words += p.chars[i++].c;
          out += kind === 'same' ? words : kind === 'del' ? `[-${words}-]` : `[+${words}+]`;
        }
        return p.label ? `${p.label} ${out}` : out;
      }),
    select(first, last = first) {
      doc.selected = [first, last];
    },
    globals: {
      Office: {
        onReady: async () => ({ host: 'Word', platform: 'PC' }),
        EventType: { DocumentSelectionChanged: 'documentSelectionChanged' },
        context: {
          requirements: { isSetSupported: (_, version) => Number(version.split('.')[1]) <= api },
          document: { addHandlerAsync() {} }
        }
      },
      Word: { run: async work => work(context()) }
    }
  };
}

module.exports = { openWord };
