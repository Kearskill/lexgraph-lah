/* ==========================================================================
   Word Add-in Simulator Controller — Syncs Contract Canvas & Task Pane Iframe
   ========================================================================== */
(function initLexGraphSimulator() {
  'use strict';

  const IS_VISUAL_TEST = new URLSearchParams(window.location.search).get('visual_test') === '1';
  if (IS_VISUAL_TEST) {
    document.documentElement.classList.add('visual-test-mode');
    window.__LEXGRAPH_VISUAL_TEST__ = true;
  }

  const INITIAL_CLAUSES = [
    {
      clauseId: 'Clause 5.1',
      heading: 'Clause 5.1 — Personal Data Breach Notification',
      regimeTag: 'PDPA Act 709 / Act A1727',
      text: 'Clause 5.1 Personal Data Breach Notification: The Data Processor (DPO Ali Bin Abu, NRIC 900101-14-5678, dpo@vendor-example.my) shall notify the Data Controller of any personal data breach within 10 calendar days of confirmation.'
    },
    {
      clauseId: 'Clause 6.2',
      heading: 'Clause 6.2 — NCII Cyber Security Incident Notice',
      regimeTag: 'CSA Act 854 / P.U. (A) 220/2024',
      text: 'Clause 6.2 Cyber Incident Notice: Vendor operating National Critical Information Infrastructure services shall notify Client and NACSA of any cyber security incident within 72 hours without regulatory triage safeguards.'
    },
    {
      clauseId: 'Clause 8.4',
      heading: 'Clause 8.4 — Consolidated e-Invoicing Schedule',
      regimeTag: 'Income Tax Act 1967 [Act 53] s. 82C',
      text: 'Clause 8.4 Billing Schedule: Single enterprise license transactions exceeding RM 18,500 may be batched into monthly consolidated e-invoices without buyer TIN validation.'
    },
    {
      clauseId: 'Clause 11.1',
      heading: 'Clause 11.1 — Weekly Service Working Hours',
      regimeTag: 'Employment Act 1955 [Act 265] s. 60A',
      text: 'Clause 11.1 Working Hours: Normal contractual weekly working hours for operations staff in Kuala Lumpur shall be 54 hours per week before overtime.'
    }
  ];

  // A clause is a row of pieces: words that stay, words taken out and words put in.
  const fresh = () => INITIAL_CLAUSES.map(c => ({ ...c, pieces: [{ kind: 'same', text: c.text }] }));

  let clauses = fresh();
  let comments = [];
  let selectedClauseId = clauses[0].clauseId;

  function esc(val) {
    return String(val == null ? '' : val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /** The words of a clause with every tracked change accepted. */
  const textOf = clause => clause.pieces.filter(p => p.kind !== 'del').map(p => p.text).join('');

  /** Cuts a piece in two where a position in the present text falls inside it. */
  function cut(pieces, at) {
    return pieces.flatMap(piece => {
      const length = piece.kind === 'del' ? 0 : piece.text.length;
      const here = at;
      at -= length;
      return here > 0 && here < length
        ? [{ ...piece, text: piece.text.slice(0, here) }, { ...piece, text: piece.text.slice(here) }]
        : [piece];
    });
  }

  /** Makes one tracked change. Positions count the characters of `textOf(clause)`. */
  function change(clause, { from, to, text }) {
    const out = [];
    let end = 0;
    let isIn = !text;
    const putIn = () => {
      if (!isIn) out.push({ kind: 'ins', text });
      isIn = true;
    };
    for (const piece of cut(cut(clause.pieces, to), from)) {
      const start = end;
      if (piece.kind !== 'del') end += piece.text.length;
      if (piece.kind === 'del' || end <= from || start >= to) {
        if (piece.kind !== 'del' && start >= to) putIn();
        out.push(piece);
      } else if (piece.kind === 'same') {
        out.push({ kind: 'del', text: piece.text });
      } // Words that were only put in as a tracked change leave no trace, as in Word.
    }
    putIn();
    clause.pieces = out;
  }

  function postToTaskpane(msg) {
    const frame = document.getElementById('wordTaskpaneFrame');
    if (frame && frame.contentWindow) {
      frame.contentWindow.postMessage({ source: 'lexgraph-simulator-host', ...msg }, window.location.origin);
    }
  }

  function piecesHtml(clause) {
    const kinds = { same: '', del: 'word-del', ins: `word-ins${clause.isFromLibrary ? ' sim-tracked-ins' : ''}` };
    return clause.pieces
      .map(({ kind, text }) => {
        const words = esc(text).replace(/\n/g, '<br>');
        if (kind === 'same') return words;
        const id = clause.isFromLibrary ? ` data-safe-harbor-id="${esc(clause.clauseId)}"` : '';
        return `<${kind} class="${kinds[kind]}"${id}>${words}</${kind}>`;
      })
      .join('');
  }

  function renderClauses() {
    const container = document.getElementById('wordClausesContainer');
    if (!container) return;
    container.innerHTML = clauses
      .map(c => {
        const isSel = c.clauseId === selectedClauseId;
        const isChanged = c.pieces.some(p => p.kind !== 'same');
        return `
          <div class="word-clause-block ${isSel ? 'is-selected' : ''}" data-clause-id="${esc(c.clauseId)}" tabindex="0" role="button" aria-pressed="${isSel}">
            <div class="word-clause-head">
              <span class="word-clause-title">${esc(c.heading)}</span>
              <span class="word-clause-tag mono">${esc(c.regimeTag)}</span>
            </div>
            <div class="word-clause-body">${piecesHtml(c)}</div>
            ${isChanged ? '<div class="word-redline-meta mono">Tracked change &middot; LexGraph add-in</div>' : ''}
          </div>
        `;
      })
      .join('');

    container.querySelectorAll('.word-clause-block').forEach(el => {
      const selectHandler = () => {
        selectedClauseId = el.getAttribute('data-clause-id') || clauses[0].clauseId;
        renderClauses();
        postToTaskpane({ type: 'LEXGRAPH_SELECTION_CHANGED' });
      };
      el.addEventListener('click', selectHandler);
      el.addEventListener('keydown', evt => {
        if (evt.key === 'Enter' || evt.key === ' ') {
          evt.preventDefault();
          selectHandler();
        }
      });
    });
  }

  function renderComments() {
    const rail = document.getElementById('wordMarginRail');
    const countEl = document.getElementById('marginCommentCount');
    if (countEl) countEl.textContent = String(comments.length);
    if (!rail) return;
    if (comments.length === 0) {
      rail.innerHTML = '<div class="margin-empty">No statutory review comments inserted yet. Audit a clause and click Insert Margin Comment.</div>';
      return;
    }
    rail.innerHTML = comments
      .map(
        ({ clauseId, words }) => `
        <div class="margin-comment-card">
          <div class="margin-comment-author">${esc(clauseId)} &middot; LexGraph add-in</div>
          ${words
            .split('\n')
            .map(line => `<div class="margin-comment-body">${esc(line)}</div>`)
            .join('')}
        </div>
      `
      )
      .join('');
  }

  window.simResetDocument = function simResetDocument() {
    clauses = fresh();
    comments = [];
    selectedClauseId = clauses[0].clauseId;
    renderClauses();
    renderComments();
    postToTaskpane({ type: 'LEXGRAPH_SELECTION_CHANGED' });
  };

  /** Does what the pane asks for. Throws when the clause it means is not there. */
  function answer(type, payload) {
    if (type === 'LEXGRAPH_READ') {
      return clauses
        .filter(c => payload.scope === 'document' || c.clauseId === selectedClauseId)
        .map(c => ({ ref: c.clauseId, text: textOf(c) }));
    }
    if (type === 'LEXGRAPH_INSERT_CLAUSE') {
      const { id, title, text, citation } = payload;
      const added = {
        clauseId: id,
        heading: `${id} — ${title}`,
        regimeTag: citation,
        pieces: [{ kind: 'ins', text }],
        isFromLibrary: true
      };
      clauses = clauses.filter(c => c.clauseId !== id);
      clauses.splice(clauses.findIndex(c => c.clauseId === selectedClauseId) + 1, 0, added);
      selectedClauseId = id;
      renderClauses();
      return { done: true };
    }
    const clause = clauses.find(c => c.clauseId === payload.ref);
    if (!clause) throw new Error('This clause is no longer in the contract.');
    if (type === 'LEXGRAPH_CHANGE') {
      [...payload.changes].reverse().forEach(c => change(clause, c));
      renderClauses();
    } else if (type === 'LEXGRAPH_COMMENT') {
      comments.unshift({ clauseId: clause.clauseId, words: payload.words });
      renderComments();
    }
    return { done: true };
  }

  window.addEventListener('message', evt => {
    const frame = document.getElementById('wordTaskpaneFrame');
    const msg = evt.data;
    if (evt.origin !== window.location.origin || !frame || evt.source !== frame.contentWindow) return;
    if (!msg || msg.source !== 'lexgraph-taskpane') return;
    let payload;
    try {
      payload = answer(msg.type, msg.payload || {});
    } catch (err) {
      payload = { refused: err.message };
    }
    postToTaskpane({ type: 'LEXGRAPH_RPC_REPLY', requestId: msg.requestId, payload });
  });

  window.addEventListener('DOMContentLoaded', () => {
    renderClauses();
    renderComments();
    window.__LEXGRAPH_SIMULATOR_READY__ = true;
  });
})();
