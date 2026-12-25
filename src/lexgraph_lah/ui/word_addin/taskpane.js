/* ==========================================================================
   Word Task Pane Controller — SSE Streaming + 1-Click Tracked Redlines
   ========================================================================== */
(function initLexGraphTaskpane() {
  'use strict';

  const IS_VISUAL_TEST = new URLSearchParams(window.location.search).get('visual_test') === '1';
  if (IS_VISUAL_TEST) {
    document.documentElement.classList.add('visual-test-mode');
    window.__LEXGRAPH_VISUAL_TEST__ = true;
  }

  let currentLang = 'en';
  let currentPersona = 'PRACTITIONER';
  let activeClauseId = 'Clause 5.1';
  let activeSelectionText = '';
  let lastAuditData = null;
  let safeHarborClauses = [];
  let activeTab = 'findings';

  // Today in Malaysia. Screenshots keep one date, so that they can be compared.
  function todayInMalaysia() {
    if (IS_VISUAL_TEST) return '2026-03-15';
    return new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString().slice(0, 10);
  }

  function esc(val) {
    return String(val == null ? '' : val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function lawOf(data, nodeId) {
    const pair = (data.bilingual_provisions || []).find(p =>
      [p.en_node, p.bm_node].some(n => n && n.node_id === nodeId)
    );
    const node = (data.active_statutes || []).find(n => n.node_id === nodeId);
    return { citation: (pair || node || {}).citation || nodeId, pair: pair || null };
  }

  function lawsOf(data, finding) {
    return (finding.violated_statute_ids || []).map(id => lawOf(data, id));
  }

  function citationsOf(laws) {
    return [...new Set(laws.map(law => law.citation))].join(', ');
  }

  function lawTextHtml(pair) {
    if (!pair) return '';
    const line = (label, node) =>
      node
        ? `<div class="tp-crosswalk-lang"><strong>${label}${node.node_id === pair.authoritative_node_id ? ' (authoritative)' : ''}:</strong> ${esc(node.text)}</div>`
        : '';
    return `
            <details class="tp-crosswalk">
              <summary>Law text: ${esc(pair.citation)}</summary>
              <div class="tp-crosswalk-body">
                ${line('EN', pair.en_node)}
                ${line('BM', pair.bm_node)}
              </div>
            </details>`;
  }

  function showToast(msg) {
    const el = document.getElementById('tpToast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    if (!IS_VISUAL_TEST) {
      clearTimeout(showToast._timer);
      showToast._timer = setTimeout(() => el.classList.add('hidden'), 2600);
    }
  }

  window.tpSetLanguage = function tpSetLanguage(lang) {
    currentLang = lang === 'bm' ? 'bm' : 'en';
    const enBtn = document.getElementById('tpLangEnBtn');
    const bmBtn = document.getElementById('tpLangBmBtn');
    if (enBtn && bmBtn) {
      enBtn.classList.toggle('is-active', currentLang === 'en');
      enBtn.setAttribute('aria-pressed', String(currentLang === 'en'));
      bmBtn.classList.toggle('is-active', currentLang === 'bm');
      bmBtn.setAttribute('aria-pressed', String(currentLang === 'bm'));
    }
    if (lastAuditData) {
      renderAuditResult(lastAuditData);
    }
    window.tpRenderSafeHarborClauses();
  };

  window.tpSetPersona = function tpSetPersona(persona) {
    currentPersona = persona === 'RAKYAT' ? 'RAKYAT' : 'PRACTITIONER';
    const pBtn = document.getElementById('tpPersonaPractBtn');
    const rBtn = document.getElementById('tpPersonaRakyatBtn');
    if (pBtn && rBtn) {
      pBtn.classList.toggle('is-active', currentPersona === 'PRACTITIONER');
      pBtn.setAttribute('aria-pressed', String(currentPersona === 'PRACTITIONER'));
      rBtn.classList.toggle('is-active', currentPersona === 'RAKYAT');
      rBtn.setAttribute('aria-pressed', String(currentPersona === 'RAKYAT'));
    }
    if (lastAuditData) {
      renderAuditResult(lastAuditData);
    }
    window.tpRenderSafeHarborClauses();
  };

  function updateSelectionDisplay(sel) {
    if (!sel) return;
    activeClauseId = sel.clauseId || sel.selectedClauseId || activeClauseId;
    activeSelectionText = sel.selectedText || sel.text || activeSelectionText;
    const badge = document.getElementById('tpClauseBadge');
    const preview = document.getElementById('tpSelectionPreview');
    if (badge) badge.textContent = activeClauseId;
    if (preview) preview.textContent = activeSelectionText || 'No clause text selected.';
  }

  window.tpSyncSelection = async function tpSyncSelection() {
    const sel = await window.LexGraphWordBridge.getSelectedClause();
    updateSelectionDisplay(sel);
  };

  function setProgress(stepCount, label) {
    const bar = document.getElementById('sseProgressBar');
    const countEl = document.getElementById('tpSseStepCount');
    const txtEl = document.getElementById('tpSseStatusText');
    const clamped = Math.max(0, Math.min(5, stepCount));
    if (bar) {
      bar.setAttribute('aria-valuenow', String(clamped));
      bar.querySelectorAll('.tp-sse-seg').forEach((seg, idx) => {
        seg.classList.toggle('is-done', idx < clamped);
      });
    }
    if (countEl) countEl.textContent = `${clamped} / 5`;
    if (txtEl && label) txtEl.textContent = label;
  }

  function setBusy(scopeMode, isBusy) {
    const selBtn = document.getElementById('auditSelectedBtn');
    const docBtn = document.getElementById('scanFullDocBtn');
    [selBtn, docBtn].forEach(btn => {
      if (!btn) return;
      btn.disabled = isBusy;
      const isTarget =
        (scopeMode === 'selection' && btn === selBtn) ||
        (scopeMode === 'document' && btn === docBtn);
      btn.setAttribute('aria-busy', String(isBusy && isTarget));
      const icon = btn.querySelector('svg');
      if (icon) {
        icon.classList.toggle('tp-spin', isBusy && isTarget);
      }
    });
  }

  function classifyFindingStatus(finding) {
    if (finding.is_voluntary_guideline || finding.deontic_modality === 'VOLUNTARY_GUIDELINE') {
      return { label: 'VOLUNTARY_GUIDELINE', css: 'tp-badge-voluntary' };
    }
    if (finding.is_pre_commencement_advisory || finding.deontic_modality === 'PRE_COMMENCEMENT_ADVISORY') {
      return { label: 'PRE_COMMENCEMENT_ADVISORY', css: 'tp-badge-warning' };
    }
    const noBreach =
      finding.severity === 'LOW' &&
      finding.satisfies_deontic_envelope !== false &&
      (!finding.violated_statute_ids || finding.violated_statute_ids.length === 0);
    if (noBreach) {
      return { label: 'COMPLIANT', css: 'tp-badge-compliant' };
    }
    return { label: 'DEONTIC_REGRESSION', css: 'tp-badge-breach' };
  }

  function shortAttestationHash(data) {
    const man = data && data.attestation_manifest;
    if (man && man.manifest_sha256) {
      return `ED25519:${String(man.manifest_sha256).slice(0, 10).toUpperCase()}`;
    }
    if (man && man.manifest_id) {
      return String(man.manifest_id).slice(0, 14);
    }
    return 'VERIFIED';
  }

  function renderAuditResult(data) {
    lastAuditData = data;
    const container = document.getElementById('tpFindingsList');
    if (!container) return;

    const piiCount = (data.pii_scrub && data.pii_scrub.redaction_count) || 0;
    const costMyr = Number((data.telemetry && data.telemetry.estimated_cost_myr) || 0);
    const shortHash = shortAttestationHash(data);

    const piiEl = document.getElementById('tpPiiCount');
    const finEl = document.getElementById('tpFinOpsMyr');
    const sigEl = document.getElementById('tpAttestationHash');
    if (piiEl) piiEl.textContent = String(piiCount);
    if (finEl) finEl.textContent = `RM ${costMyr.toFixed(4)}`;
    if (sigEl) sigEl.textContent = shortHash;

    const findings = data.findings || [];

    if (findings.length === 0) {
      container.innerHTML = `
        <div class="tp-card">
          <div class="tp-card-head">
            <span class="tp-card-clause">${esc(activeClauseId)}</span>
            <span class="tp-badge tp-badge-compliant mono">COMPLIANT</span>
          </div>
          <div class="tp-card-rationale">${esc(data.executive_summary || 'No statutory regressions detected for the active reference date.')}</div>
        </div>
      `;
      return;
    }

    container.innerHTML = findings
      .map((f, idx) => {
        const st = classifyFindingStatus(f);
        const laws = lawsOf(data, f);
        const lawWithText = laws.find(law => law.pair);
        const rationaleText =
          currentPersona === 'RAKYAT' && data.rakyat_summary
            ? (currentLang === 'bm' ? data.rakyat_summary.plain_summary_bm : data.rakyat_summary.plain_summary_en)
            : f.rationale;

        return `
          <article class="tp-card" data-finding-index="${idx}" data-clause-id="${esc(f.clause_id)}">
            <div class="tp-card-head">
              <div>
                <div class="tp-card-clause">${esc(f.clause_id)} &middot; ${esc(f.category)}</div>
                <div class="tp-caption mono">${esc(citationsOf(laws))}</div>
              </div>
              <span class="tp-badge ${st.css} mono">${st.label}</span>
            </div>
            ${f.concession_headroom && f.concession_headroom.label ? `<span class="tp-headroom-badge ${f.concession_headroom.status === 'BREACHED' ? 'is-breach' : ''} mono">${esc(f.concession_headroom.label)}</span>` : ''}
            <div class="tp-card-rationale">${esc(rationaleText)}</div>
            <div class="tp-redline-box">
              <div class="tp-redline-label">Suggested wording</div>
              <div>${esc(f.recommended_redline)}</div>
            </div>
            ${lawTextHtml(lawWithText && lawWithText.pair)}
            <div class="tp-card-actions">
              <button type="button" class="tp-btn tp-btn-primary tp-btn-sm" data-action="apply-redline" data-finding-idx="${idx}">
                Apply Tracked Redline
              </button>
              <button type="button" class="tp-btn tp-btn-secondary tp-btn-sm" data-action="insert-comment" data-finding-idx="${idx}">
                Insert Margin Comment
              </button>
            </div>
          </article>
        `;
      })
      .join('');

    container.querySelectorAll('button[data-action]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-finding-idx'));
        const action = btn.getAttribute('data-action');
        const finding = findings[idx];
        if (!finding) return;
        const cite = citationsOf(lawsOf(data, finding));
        const targetClauseId = activeClauseId && activeClauseId !== 'Word-Selection' ? activeClauseId : finding.clause_id;

        if (action === 'apply-redline') {
          const res = await window.LexGraphWordBridge.applyTrackedRedline({
            clauseId: targetClauseId,
            originalText: finding.exact_quote || activeSelectionText,
            replacementText: finding.recommended_redline,
            author: 'LexGraph Counsel',
            statutoryCite: cite
          });
          showToast(res && res.applied ? `Tracked change made in ${targetClauseId}` : `The change could not be made in ${targetClauseId}`);
        } else if (action === 'insert-comment') {
          const bounds = (data.deontic_envelope && data.deontic_envelope.resolved_bounds) || {};
          const notice = finding.proposed_notice_hours != null && bounds.incident_notice_max_hours;
          const boundLabel = notice
            ? `Notice within ${notice.strictest_value} hours (${notice.dominating_citation})`
            : '';
          const res = await window.LexGraphWordBridge.insertStatutoryMarginComment({
            clauseId: targetClauseId,
            citation: cite,
            deonticBound: boundLabel,
            authoritySummary: finding.rationale,
            attestationShortHash: shortHash
          });
          showToast(res && res.inserted ? `Comment added to ${targetClauseId}` : `The comment could not be added to ${targetClauseId}`);
        }
      });
    });
  }

  async function streamComplianceAudit(payload) {
    const res = await fetch('/compliance/stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    if (!res.body || typeof res.body.getReader !== 'function') {
      const jsonRes = await fetch('/compliance/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      setProgress(5, 'Audit completed (5 / 5)');
      return await jsonRes.json();
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let completedPayload = null;
    let nodeSteps = 0;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split('\n\n');
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        let evName = '';
        let dataLine = '';
        block.split('\n').forEach(line => {
          if (line.startsWith('event:')) evName = line.slice(6).trim();
          else if (line.startsWith('data:')) dataLine += line.slice(5).trim();
        });
        if (!dataLine) continue;
        const parsed = JSON.parse(dataLine);
        if (evName === 'node_update') {
          nodeSteps = Math.min(5, Math.max(nodeSteps + 1, parsed.step_index || 1));
          setProgress(nodeSteps, `Node: ${parsed.node || 'running'}`);
        } else if (evName === 'finops_tick') {
          const finEl = document.getElementById('tpFinOpsMyr');
          if (finEl && parsed.estimated_cost_myr != null) {
            finEl.textContent = `RM ${Number(parsed.estimated_cost_myr).toFixed(4)}`;
          }
        } else if (evName === 'complete') {
          completedPayload = parsed;
          setProgress(5, 'Audit complete (5 / 5 nodes)');
        }
      }
    }
    return completedPayload;
  }

  function inferContextualRegimes(rawText, scopeMode) {
    const low = String(rawText || '').toLowerCase();
    const out = [];
    if (/\b(?:pdpa|act\s*709|a1727|personal\s+data|data\s+processor|commissioner)\b/.test(low)) {
      out.push('ACT_709');
    }
    if (/\b(?:ncii|nacsa|act\s*854|p\.u\.\s*\(a\)\s*220|cyber\s+security)\b/.test(low)) {
      out.push('ACT_854');
    }
    if (/\b(?:bnm|rmit|bank\s+negara|financial\s+institution)\b/.test(low)) {
      out.push('BNM_RMIT');
    }
    if (/\b(?:myinvois|e-?invoice|act\s*53|82c)\b/.test(low)) {
      out.push('ACT_53');
    }
    if (/\b(?:working\s+hours|overtime|act\s*265|employment\s+act|cap\.?\s*67|cap\.?\s*76)\b/.test(low)) {
      out.push('ACT_265');
    }
    if (out.length === 0) {
      return scopeMode === 'document' ? ['ACT_709', 'ACT_854', 'ACT_53', 'ACT_265'] : ['ACT_709'];
    }
    return out;
  }

  function formatCompactMyr(val) {
    const n = Number(val || 0);
    if (!Number.isFinite(n) || n === 0) return 'RM 0';
    if (n >= 1000000) return `RM ${(n / 1000000).toFixed(1)}M`;
    if (n >= 1000) return `RM ${Math.round(n / 1000)}k`;
    return `RM ${n.toFixed(0)}`;
  }

  async function tpRefreshExposure(rawText, asOfDate, regimes) {
    try {
      const resp = await fetch('/api/v1/exposure/calculate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          document_id: 'WORD-TP-EXPOSURE',
          raw_text: rawText || '',
          as_of_date: asOfDate || todayInMalaysia(),
          regimes: Array.isArray(regimes) && regimes.length ? regimes : ['ACT_709', 'ACT_378'],
          total_contract_value_myr: '500000.00'
        })
      });
      if (!resp.ok) return;
      const exp = await resp.json();
      const gapEl = document.getElementById('tpCapGapMyr');
      const stampEl = document.getElementById('tpStampDutyMyr');
      const illBadge = document.getElementById('tpCapIllusionBadge');
      if (gapEl) gapEl.textContent = formatCompactMyr(exp.unhedged_exposure_gap_myr);
      if (stampEl && exp.stamp_duty_assessment) {
        stampEl.textContent = formatCompactMyr(exp.stamp_duty_assessment.total_payable_myr);
      }
      if (illBadge) {
        const hasWitness = Array.isArray(exp.cap_illusion_witnesses) && exp.cap_illusion_witnesses.length > 0;
        illBadge.classList.toggle('hidden', !hasWitness);
      }
    } catch (_) {
      // Non-fatal in offline/RBAC viewer mode
    }
  }

  window.tpRunAudit = async function tpRunAudit(scopeMode) {
    setBusy(scopeMode, true);
    setProgress(0, 'Running 5-node statutory graph...');
    try {
      const sel = await window.LexGraphWordBridge.getSelectedClause();
      updateSelectionDisplay(sel);
      const rawText =
        scopeMode === 'document'
          ? await window.LexGraphWordBridge.getFullDocumentText()
          : activeSelectionText;
      const dateVal = (document.getElementById('tpAsOfDate') || {}).value || todayInMalaysia();
      const scopeVal = (document.getElementById('tpTerritory') || {}).value || 'All Malaysia';

      const payload = {
        document_id: `WORD-${scopeMode.toUpperCase()}`,
        raw_text: rawText || activeSelectionText,
        as_of_date: dateVal,
        territorial_scope: scopeVal,
        persona: currentPersona,
        language: currentLang,
        regimes: inferContextualRegimes(rawText || activeSelectionText, scopeMode)
      };
      const result = await streamComplianceAudit(payload);
      if (result) {
        renderAuditResult(result);
        await tpRefreshExposure(payload.raw_text, payload.as_of_date, payload.regimes);
        window.__LEXGRAPH_TP_AUDIT_READY__ = true;
      }
    } catch (err) {
      showToast(`Audit error: ${err.message || err}`);
      setProgress(0, 'Audit failed');
    } finally {
      setBusy(scopeMode, false);
    }
  };

  window.tpSwitchTab = async function tpSwitchTab(tabName) {
    activeTab = tabName === 'safeharbor' ? 'safeharbor' : 'findings';
    const findingsEl = document.getElementById('tpFindingsList');
    const shEl = document.getElementById('tpSafeHarborPanel');
    const fBtn = document.getElementById('tpTabFindingsBtn');
    const sBtn = document.getElementById('tpTabSafeHarborBtn');
    if (findingsEl) findingsEl.classList.toggle('hidden', activeTab !== 'findings');
    if (shEl) shEl.classList.toggle('hidden', activeTab !== 'safeharbor');
    if (fBtn) {
      fBtn.classList.toggle('is-active', activeTab === 'findings');
      fBtn.setAttribute('aria-selected', String(activeTab === 'findings'));
    }
    if (sBtn) {
      sBtn.classList.toggle('is-active', activeTab === 'safeharbor');
      sBtn.setAttribute('aria-selected', String(activeTab === 'safeharbor'));
    }
    if (activeTab === 'safeharbor' && safeHarborClauses.length === 0) {
      await loadSafeHarborClauses();
    }
  };

  async function loadSafeHarborClauses() {
    try {
      const resp = await fetch('/api/v1/word-addin/safe-harbor-clauses');
      if (resp.ok) {
        const data = await resp.json();
        safeHarborClauses = Array.isArray(data.clauses) ? data.clauses : [];
        window.tpRenderSafeHarborClauses();
      }
    } catch (err) {
      showToast(`The clause library could not be loaded: ${err.message || err}`);
    }
  }

  window.tpRenderSafeHarborClauses = function tpRenderSafeHarborClauses() {
    const listEl = document.getElementById('tpSafeHarborList');
    const filterEl = document.getElementById('tpSafeHarborRegimeFilter');
    if (!listEl) return;
    const regimeVal = filterEl ? filterEl.value : 'ALL';
    const visible = safeHarborClauses.filter(
      c =>
        regimeVal === 'ALL' ||
        c.regime_id === regimeVal ||
        (Array.isArray(c.regime_ids) && c.regime_ids.includes(regimeVal))
    );
    if (visible.length === 0) {
      listEl.innerHTML = '<div class="tp-empty-state"><div class="tp-empty-sub">No clauses match selected regime filter.</div></div>';
      return;
    }
    listEl.innerHTML = visible
      .map(c => {
        const clauseBody = currentLang === 'bm' ? c.clause_bm : c.clause_en;
        return `
          <article class="tp-sh-card" data-sh-id="${esc(c.clause_id)}">
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px;">
              <span class="tp-badge tp-badge-accent mono">${esc(c.regime_id)}</span>
              <span class="tp-caption mono">${esc(c.citation)}</span>
            </div>
            <div class="tp-sh-title">${esc(c.title)}</div>
            <div class="tp-sh-text">${esc(clauseBody)}</div>
            <div class="tp-caption">${esc(c.note)}</div>
            <button type="button" class="tp-btn tp-btn-primary tp-insert-sh-btn" data-sh-id="${esc(c.clause_id)}" onclick="tpInsertSafeHarbor('${esc(c.clause_id)}')">
              <span>Insert Tracked Clause</span>
            </button>
          </article>
        `;
      })
      .join('');
  };

  window.tpInsertSafeHarbor = async function tpInsertSafeHarbor(clauseId) {
    const item = safeHarborClauses.find(c => c.clause_id === clauseId);
    if (!item) return;
    const textToInsert = currentLang === 'bm' ? item.clause_bm : item.clause_en;
    const res = await window.LexGraphWordBridge.insertSafeHarborClause({
      clauseId: item.clause_id,
      title: item.title,
      text: textToInsert,
      statutoryCite: item.citation
    });
    if (res && res.inserted) {
      showToast(`Clause added: ${item.title}`);
      window.__LEXGRAPH_TP_SH_INSERTED__ = item.clause_id;
    } else {
      showToast('The clause could not be added.');
    }
  };

  window.addEventListener('DOMContentLoaded', async () => {
    const dateInput = document.getElementById('tpAsOfDate');
    if (dateInput) dateInput.value = todayInMalaysia();
    const info = await window.LexGraphWordBridge.init(sel => updateSelectionDisplay(sel));
    const badge = document.getElementById('tpHostBadge');
    if (badge) {
      badge.textContent = info.mode === 'office_js' ? 'OFFICE.JS' : 'MOCK HOST';
      badge.className = info.mode === 'office_js' ? 'tp-badge tp-badge-compliant mono' : 'tp-badge tp-badge-accent mono';
    }
    await window.tpSyncSelection();
    await loadSafeHarborClauses();
    window.__LEXGRAPH_TP_READY__ = true;
  });
})();
