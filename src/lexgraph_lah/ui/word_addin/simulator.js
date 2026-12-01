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

  let clauses = INITIAL_CLAUSES.map(c => ({ ...c, trackedEdit: null }));
  let comments = [];
  let selectedClauseId = clauses[0].clauseId;

  function esc(val) {
    return String(val == null ? '' : val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function currentFullDocumentText() {
    return clauses.map(c => (c.trackedEdit ? c.trackedEdit.replacementText : c.text)).join('\n\n');
  }

  function selectedClauseObj() {
    return clauses.find(c => c.clauseId === selectedClauseId) || clauses[0];
  }

  function postToTaskpane(msg) {
    const frame = document.getElementById('wordTaskpaneFrame');
    if (frame && frame.contentWindow) {
      frame.contentWindow.postMessage({ source: 'lexgraph-simulator-host', ...msg }, '*');
    }
  }

  function renderClauses() {
    const container = document.getElementById('wordClausesContainer');
    if (!container) return;
    container.innerHTML = clauses
      .map(c => {
        const isSel = c.clauseId === selectedClauseId;
      const bodyHtml = c.trackedEdit
          ? c.trackedEdit.originalText
            ? `<del class="word-del">${esc(c.trackedEdit.originalText)}</del> <ins class="word-ins">${esc(c.trackedEdit.replacementText)}</ins>
               <div class="word-redline-meta mono">Tracked Revision &middot; ${esc(c.trackedEdit.author)} &middot; ${esc(c.trackedEdit.timestamp)} &middot; ${esc(c.trackedEdit.statutoryCite)}</div>`
            : `<ins class="word-ins sim-tracked-ins" data-safe-harbor-id="${esc(c.clauseId)}">${esc(c.trackedEdit.replacementText)}</ins>
               <div class="word-redline-meta mono">Safe-Harbor Tracked Insertion &middot; ${esc(c.trackedEdit.author)} &middot; ${esc(c.trackedEdit.timestamp)} &middot; ${esc(c.trackedEdit.statutoryCite)}</div>`
          : esc(c.text);

        return `
          <div class="word-clause-block ${isSel ? 'is-selected' : ''}" data-clause-id="${esc(c.clauseId)}" tabindex="0" role="button" aria-pressed="${isSel}">
            <div class="word-clause-head">
              <span class="word-clause-title">${esc(c.heading)}</span>
              <span class="word-clause-tag mono">${esc(c.regimeTag)}</span>
            </div>
            <div class="word-clause-body">${bodyHtml}</div>
          </div>
        `;
      })
      .join('');

    container.querySelectorAll('.word-clause-block').forEach(el => {
      const selectHandler = () => {
        selectedClauseId = el.getAttribute('data-clause-id') || clauses[0].clauseId;
        renderClauses();
        const cur = selectedClauseObj();
        postToTaskpane({
          type: 'LEXGRAPH_SELECTION_CHANGED',
          payload: {
            clauseId: cur.clauseId,
            text: cur.trackedEdit ? cur.trackedEdit.replacementText : cur.text,
            fullDocumentText: currentFullDocumentText()
          }
        });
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
        cm => `
        <div class="margin-comment-card">
          <div class="margin-comment-author">${esc(cm.clauseId)} &middot; LexGraph Counsel</div>
          <div class="margin-comment-cite mono">${esc(cm.citation)}</div>
          <div class="margin-comment-cite mono">${esc(cm.deonticBound)}</div>
          <div class="margin-comment-body">${esc(cm.authoritySummary)}</div>
          <div class="margin-comment-hash mono">${esc(cm.attestationShortHash)}</div>
        </div>
      `
      )
      .join('');
  }

  window.simResetDocument = function simResetDocument() {
    clauses = INITIAL_CLAUSES.map(c => ({ ...c, trackedEdit: null }));
    comments = [];
    selectedClauseId = clauses[0].clauseId;
    renderClauses();
    renderComments();
    const cur = selectedClauseObj();
    postToTaskpane({
      type: 'LEXGRAPH_SELECTION_CHANGED',
      payload: {
        clauseId: cur.clauseId,
        text: cur.text,
        fullDocumentText: currentFullDocumentText()
      }
    });
  };

  window.addEventListener('message', evt => {
    const msg = evt.data;
    if (!msg || typeof msg !== 'object' || msg.source !== 'lexgraph-taskpane') return;

    const { requestId, type, payload } = msg;
    const reply = data => {
      if (evt.source && typeof evt.source.postMessage === 'function') {
        evt.source.postMessage(
          { source: 'lexgraph-simulator-host', type: 'LEXGRAPH_RPC_REPLY', requestId, payload: data },
          '*'
        );
      }
    };

    if (type === 'LEXGRAPH_GET_STATE' || type === 'LEXGRAPH_GET_SELECTION') {
      const cur = selectedClauseObj();
      reply({
        clauseId: cur.clauseId,
        selectedText: cur.trackedEdit ? cur.trackedEdit.replacementText : cur.text,
        fullDocumentText: currentFullDocumentText()
      });
      return;
    }

    if (type === 'LEXGRAPH_GET_FULL_DOCUMENT') {
      reply({ fullDocumentText: currentFullDocumentText() });
      return;
    }

    if (type === 'LEXGRAPH_APPLY_REDLINE') {
      const targetId = (payload && payload.clauseId) || selectedClauseId;
      const idx = clauses.findIndex(c => c.clauseId === targetId);
      const targetIdx = idx >= 0 ? idx : 0;
      const orig = (payload && payload.originalText) || clauses[targetIdx].text;
      const repl = (payload && payload.replacementText) || clauses[targetIdx].text;
      clauses[targetIdx].trackedEdit = {
        originalText: orig,
        replacementText: repl,
        author: (payload && payload.author) || 'LexGraph Counsel',
        statutoryCite: (payload && payload.statutoryCite) || 'Act 709 / Act 854',
        timestamp: IS_VISUAL_TEST ? '2026-03-15 09:00 MYT' : new Date().toISOString().slice(0, 16) + ' UTC'
      };
      renderClauses();
      reply({ applied: true, trackedChangesEnabled: true, mode: 'simulator_host' });
      return;
    }

    if (type === 'LEXGRAPH_INSERT_COMMENT') {
      comments.unshift({
        clauseId: (payload && payload.clauseId) || selectedClauseId,
        citation: (payload && payload.citation) || 'Act 709 PDPA s. 9',
        deonticBound: (payload && payload.deonticBound) || 'Statutory Floor',
        authoritySummary: (payload && payload.authoritySummary) || '',
        attestationShortHash: (payload && payload.attestationShortHash) || 'ED25519:VERIFIED'
      });
      renderComments();
      reply({ inserted: true, method: 'simulator_margin_comment', mode: 'simulator_host' });
      return;
    }

    if (type === 'LEXGRAPH_INSERT_SAFE_HARBOR') {
      const shId = (payload && payload.clauseId) || 'SH-01';
      const shTitle = (payload && payload.title) || 'Statutory Safe-Harbor Clause';
      const shText = (payload && payload.text) || '';
      const shCite = (payload && payload.statutoryCite) || 'Malaysian Statutory Baseline';
      const ts = IS_VISUAL_TEST ? '2026-03-15 09:00 MYT' : new Date().toISOString().slice(0, 16) + ' UTC';
      const existingIdx = clauses.findIndex(c => c.clauseId === shId);
      const insertedBlock = {
        clauseId: shId,
        heading: `${shId} — ${shTitle}`,
        regimeTag: shCite,
        text: shText,
        trackedEdit: {
          originalText: '',
          replacementText: shText,
          author: (payload && payload.author) || 'LexGraph Safe-Harbor Studio',
          statutoryCite: shCite,
          timestamp: ts
        }
      };
      if (existingIdx >= 0) {
        clauses[existingIdx] = insertedBlock;
      } else {
        clauses.push(insertedBlock);
      }
      selectedClauseId = shId;
      comments.unshift({
        clauseId: shId,
        citation: shCite,
        deonticBound: 'Safe-Harbor Compliant Clause',
        authoritySummary: shTitle,
        attestationShortHash: 'ED25519:SAFE-HARBOR'
      });
      renderClauses();
      renderComments();
      reply({ inserted: true, trackedChangesEnabled: true, mode: 'simulator_host', clauseId: shId });
    }
  });

  window.addEventListener('DOMContentLoaded', () => {
    renderClauses();
    renderComments();
    window.__LEXGRAPH_SIMULATOR_READY__ = true;
  });
})();
