/* ==========================================================================
   LexGraphWordBridge — Unified Office.js + Simulator MockHost Abstraction
   Zero external bundler dependencies; ES2022 vanilla JS.
   ========================================================================== */
(function initLexGraphWordBridge(globalScope) {
  'use strict';

  const DEFAULT_MOCK_CLAUSES = [
    {
      clauseId: 'Clause 5.1',
      title: 'Personal Data Breach Notification',
      text: 'Clause 5.1 Personal Data Breach Notification: The Data Processor (contact DPO Ali Bin Abu, NRIC 900101-14-5678, dpo@vendor-example.my) shall notify the Data Controller of any personal data breach within 10 calendar days of confirmation.'
    },
    {
      clauseId: 'Clause 6.2',
      title: 'NCII Cyber Security Incident Notice',
      text: 'Clause 6.2 Cyber Incident Notice: Vendor operating critical infrastructure services shall report any NCII cyber security incident within 72 hours without regulatory triage safeguards.'
    },
    {
      clauseId: 'Clause 8.4',
      title: 'Consolidated e-Invoicing Schedule (MyInvois)',
      text: 'Clause 8.4 Billing Schedule: Single enterprise software invoices exceeding RM 18,500 may be aggregated into a monthly consolidated e-invoice without buyer TIN validation under Act 53 s. 82C.'
    }
  ];

  let activeMockState = {
    selectedClauseId: DEFAULT_MOCK_CLAUSES[0].clauseId,
    selectedText: DEFAULT_MOCK_CLAUSES[0].text,
    fullDocumentText: DEFAULT_MOCK_CLAUSES.map(c => c.text).join('\n\n'),
    isEmbeddedInSimulator: false
  };

  let selectionSubscribers = [];
  const pendingRpc = new Map();
  let rpcCounter = 0;

  function isRealOfficeAvailable() {
    return (
      typeof globalScope.Office !== 'undefined' &&
      typeof globalScope.Word !== 'undefined' &&
      typeof globalScope.Word.run === 'function'
    );
  }

  function supportsWordApi14() {
    try {
      return Boolean(
        globalScope.Office &&
          globalScope.Office.context &&
          globalScope.Office.context.requirements &&
          globalScope.Office.context.requirements.isSetSupported('WordApi', '1.4')
      );
    } catch (_) {
      return false;
    }
  }

  function postToSimulator(type, payload) {
    if (globalScope.parent && globalScope.parent !== globalScope) {
      rpcCounter += 1;
      const requestId = `rpc-${rpcCounter}`;
      return new Promise(resolve => {
        const timer = setTimeout(() => {
          pendingRpc.delete(requestId);
          resolve(null);
        }, 1200);
        pendingRpc.set(requestId, res => {
          clearTimeout(timer);
          resolve(res);
        });
        globalScope.parent.postMessage(
          { source: 'lexgraph-taskpane', requestId, type, payload },
          '*'
        );
      });
    }
    return Promise.resolve(null);
  }

  globalScope.addEventListener('message', evt => {
    const msg = evt.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.source === 'lexgraph-simulator-host') {
      activeMockState.isEmbeddedInSimulator = true;
      if (msg.type === 'LEXGRAPH_RPC_REPLY' && msg.requestId && pendingRpc.has(msg.requestId)) {
        const fn = pendingRpc.get(msg.requestId);
        pendingRpc.delete(msg.requestId);
        fn(msg.payload);
        return;
      }
      if (msg.type === 'LEXGRAPH_SELECTION_CHANGED' && msg.payload) {
        activeMockState.selectedClauseId = msg.payload.clauseId || activeMockState.selectedClauseId;
        activeMockState.selectedText = msg.payload.text || activeMockState.selectedText;
        if (msg.payload.fullDocumentText) {
          activeMockState.fullDocumentText = msg.payload.fullDocumentText;
        }
        selectionSubscribers.forEach(cb => {
          try {
            cb({ ...activeMockState });
          } catch (_) {
            /* isolate subscriber failure */
          }
        });
      }
    }
  });

  const LexGraphWordBridge = {
    async init(onSelectionChange) {
      if (typeof onSelectionChange === 'function') {
        selectionSubscribers.push(onSelectionChange);
      }

      if (isRealOfficeAvailable()) {
        return new Promise(resolve => {
          globalScope.Office.onReady(info => {
            if (info && info.host && globalScope.Office.context && globalScope.Office.context.document) {
              try {
                globalScope.Office.context.document.addHandlerAsync(
                  globalScope.Office.EventType.DocumentSelectionChanged,
                  () => {
                    this.getSelectedClause().then(sel => {
                      selectionSubscribers.forEach(cb => cb(sel));
                    });
                  }
                );
              } catch (_) {
                /* handler registration best effort */
              }
            }
            resolve({
              mode: 'office_js',
              host: (info && info.host) || 'Word',
              supportsWordApi14: supportsWordApi14()
            });
          });
        });
      }

      // MockOfficeHost initialization (simulator iframe or standalone preview)
      const reply = await postToSimulator('LEXGRAPH_GET_STATE', {});
      if (reply && reply.selectedText) {
        activeMockState.isEmbeddedInSimulator = true;
        activeMockState.selectedClauseId = reply.clauseId || activeMockState.selectedClauseId;
        activeMockState.selectedText = reply.selectedText;
        if (reply.fullDocumentText) {
          activeMockState.fullDocumentText = reply.fullDocumentText;
        }
      }
      if (typeof onSelectionChange === 'function') {
        onSelectionChange({ ...activeMockState });
      }
      return {
        mode: activeMockState.isEmbeddedInSimulator ? 'simulator_host' : 'mock_standalone',
        host: 'MockOfficeHost',
        supportsWordApi14: true
      };
    },

    async getSelectedClause() {
      if (isRealOfficeAvailable()) {
        return globalScope.Word.run(async context => {
          const range = context.document.getSelection();
          range.load('text');
          await context.sync();
          const txt = (range.text || '').trim();
          return {
            clauseId: 'Word-Selection',
            selectedText: txt || activeMockState.selectedText
          };
        });
      }
      const reply = await postToSimulator('LEXGRAPH_GET_SELECTION', {});
      if (reply && reply.selectedText) {
        activeMockState.selectedClauseId = reply.clauseId || activeMockState.selectedClauseId;
        activeMockState.selectedText = reply.selectedText;
      }
      return {
        clauseId: activeMockState.selectedClauseId,
        selectedText: activeMockState.selectedText
      };
    },

    async getFullDocumentText() {
      if (isRealOfficeAvailable()) {
        return globalScope.Word.run(async context => {
          const body = context.document.body;
          body.load('text');
          await context.sync();
          return (body.text || '').trim();
        });
      }
      const reply = await postToSimulator('LEXGRAPH_GET_FULL_DOCUMENT', {});
      if (reply && reply.fullDocumentText) {
        activeMockState.fullDocumentText = reply.fullDocumentText;
      }
      return activeMockState.fullDocumentText;
    },

    async applyTrackedRedline({ clauseId, originalText, replacementText, author, statutoryCite }) {
      const cleanReplacement = String(replacementText || '').trim();
      if (!cleanReplacement) {
        return { applied: false, mode: 'noop', reason: 'Empty replacement text' };
      }

      if (isRealOfficeAvailable()) {
        return globalScope.Word.run(async context => {
          const hasTrackApi = supportsWordApi14();
          if (hasTrackApi && globalScope.Word.ChangeTrackingMode) {
            context.document.changeTrackingMode = globalScope.Word.ChangeTrackingMode.trackAll;
          }
          const range = context.document.getSelection();
          range.insertText(cleanReplacement, globalScope.Word.InsertLocation.replace);
          await context.sync();
          return {
            applied: true,
            trackedChangesEnabled: hasTrackApi,
            mode: 'office_js'
          };
        });
      }

      const simReply = await postToSimulator('LEXGRAPH_APPLY_REDLINE', {
        clauseId: clauseId || activeMockState.selectedClauseId,
        originalText: originalText || activeMockState.selectedText,
        replacementText: cleanReplacement,
        author: author || 'LexGraph Counsel',
        statutoryCite: statutoryCite || 'Act 709 / Act 854'
      });
      activeMockState.selectedText = cleanReplacement;
      return simReply || { applied: true, trackedChangesEnabled: true, mode: 'mock_standalone' };
    },

    async insertStatutoryMarginComment({ clauseId, citation, authoritySummary, attestationShortHash, deonticBound }) {
      const commentBody = [
        `[${citation || 'Malaysian Statutory Authority'}]`,
        deonticBound ? `Floor: ${deonticBound}` : '',
        authoritySummary || '',
        attestationShortHash ? `Ed25519 Attestation: ${attestationShortHash}` : ''
      ]
        .filter(Boolean)
        .join(' — ');

      if (isRealOfficeAvailable()) {
        return globalScope.Word.run(async context => {
          const range = context.document.getSelection();
          if (supportsWordApi14() && typeof range.insertComment === 'function') {
            range.insertComment(commentBody);
            await context.sync();
            return { inserted: true, method: 'insertComment', mode: 'office_js' };
          }
          range.insertText(` [COMMENT: ${commentBody}]`, globalScope.Word.InsertLocation.after);
          await context.sync();
          return { inserted: true, method: 'inline_fallback', mode: 'office_js' };
        });
      }

      const simReply = await postToSimulator('LEXGRAPH_INSERT_COMMENT', {
        clauseId: clauseId || activeMockState.selectedClauseId,
        citation: citation || 'Act 709 PDPA s. 9',
        deonticBound: deonticBound || 'Mandatory statutory bound',
        authoritySummary: authoritySummary || '',
        attestationShortHash: attestationShortHash || 'ATT-DET-0001',
        commentBody
      });
      return simReply || { inserted: true, method: 'mock_comment', mode: 'mock_standalone' };
    },

    async insertSafeHarborClause({ clauseId, title, text, statutoryCite }) {
      const cleanText = String(text || '').trim();
      if (!cleanText) {
        return { inserted: false, reason: 'Empty safe-harbor clause text' };
      }
      if (isRealOfficeAvailable()) {
        return globalScope.Word.run(async context => {
          const hasTrackApi = supportsWordApi14();
          if (hasTrackApi && globalScope.Word.ChangeTrackingMode) {
            context.document.changeTrackingMode = globalScope.Word.ChangeTrackingMode.trackAll;
          }
          const range = context.document.getSelection();
          range.insertText(`\n\n${cleanText}`, globalScope.Word.InsertLocation.after);
          await context.sync();
          return { inserted: true, trackedChangesEnabled: hasTrackApi, mode: 'office_js' };
        });
      }
      const simReply = await postToSimulator('LEXGRAPH_INSERT_SAFE_HARBOR', {
        clauseId: clauseId || 'SH-CUSTOM',
        title: title || 'Malaysian Statutory Safe-Harbor Clause',
        text: cleanText,
        statutoryCite: statutoryCite || 'Malaysian Statutory Floor',
        author: 'LexGraph Safe-Harbor Studio'
      });
      return simReply || { inserted: true, trackedChangesEnabled: true, mode: 'mock_standalone' };
    }
  };

  globalScope.LexGraphWordBridge = LexGraphWordBridge;
})(window);
