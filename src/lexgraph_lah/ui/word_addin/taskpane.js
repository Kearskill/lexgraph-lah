/* ==========================================================================
   Word Task Pane Controller — checks clauses and offers each change on its own.
   The contract is only read and changed through LexGraphWordBridge.
   ========================================================================== */
(function initLexGraphTaskpane() {
  'use strict';

  const bridge = window.LexGraphWordBridge;
  const IS_VISUAL_TEST = new URLSearchParams(window.location.search).get('visual_test') === '1';
  if (IS_VISUAL_TEST) {
    document.documentElement.classList.add('visual-test-mode');
    window.__LEXGRAPH_VISUAL_TEST__ = true;
  }

  const KEY_NAME = 'lexgraph.accessKey';
  const HOST_BADGES = {
    word: ['WORD', 'tp-badge-compliant'],
    simulator: ['SIMULATOR', 'tp-badge-accent'],
    demo: ['DEMO TEXT', 'tp-badge-warning']
  };
  const RISKS = { CRITICAL: 'Critical risk', HIGH: 'High risk', MEDIUM: 'Medium risk', LOW: 'Low risk' };

  let currentLang = 'en';
  let currentPersona = 'PRACTITIONER';
  // What was checked last: the server's answer, the text it is about, and its scope.
  let lastCheck = null;
  let safeHarborClauses = [];
  let activeTab = 'findings';

  const el = id => document.getElementById(id);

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

  function showToast(msg) {
    const toast = el('tpToast');
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.remove('hidden');
    if (!IS_VISUAL_TEST) {
      clearTimeout(showToast._timer);
      // Long enough to read: about 15 characters a second.
      showToast._timer = setTimeout(() => toast.classList.add('hidden'), Math.max(2600, msg.length * 65));
    }
  }

  /* ---------------------------------------------------------------- the server */

  function accessKey() {
    try {
      return window.sessionStorage.getItem(KEY_NAME) || '';
    } catch (_) {
      return '';
    }
  }

  window.tpSaveAccessKey = function tpSaveAccessKey() {
    try {
      window.sessionStorage.setItem(KEY_NAME, el('tpAccessKey').value.trim());
    } catch (_) {
      /* the key is then asked for again */
    }
    el('tpAccessKey').value = '';
    el('tpAccessBox').classList.add('hidden');
    showToast('Access key kept until Word is closed.');
    if (safeHarborClauses.length === 0) loadSafeHarborClauses();
  };

  /** Sends a request. An answer that is not a success becomes an error with its reason. */
  async function api(url, body) {
    const key = accessKey();
    const signIn = !key ? {} : key.split('.').length === 3 ? { Authorization: `Bearer ${key}` } : { 'X-API-Key': key };
    const res = await fetch(url, {
      method: body ? 'POST' : 'GET',
      headers: body ? { 'Content-Type': 'application/json', ...signIn } : signIn,
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    if (res.ok) return res;
    if (res.status === 401 || res.status === 403) {
      el('tpAccessBox').classList.remove('hidden');
      throw new Error('The server asks for an access key. Enter it above and try again.');
    }
    let reason = '';
    try {
      const { detail } = await res.json();
      reason = Array.isArray(detail) ? detail.map(d => d.msg).join('; ') : String(detail || '');
    } catch (_) {
      /* no reason given */
    }
    throw new Error(reason || `The server answered with error ${res.status}.`);
  }

  async function streamComplianceAudit(payload) {
    const res = await api('/compliance/stream', payload);
    if (!res.body || typeof res.body.getReader !== 'function') {
      return (await api('/compliance/check', payload)).json();
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let answer = null;
    let steps = 0;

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
          steps = Math.min(5, Math.max(steps + 1, parsed.step_index || 1));
          setProgress(steps, `Node: ${parsed.node || 'running'}`);
        } else if (evName === 'finops_tick' && parsed.estimated_cost_myr != null) {
          el('tpFinOpsMyr').textContent = `RM ${Number(parsed.estimated_cost_myr).toFixed(4)}`;
        } else if (evName === 'complete') {
          answer = parsed;
        }
      }
    }
    if (!answer) throw new Error('The answer broke off. Try again.');
    return answer;
  }

  /* --------------------------------------------------------------- the settings */

  function choose(onId, offId) {
    [[onId, true], [offId, false]].forEach(([id, on]) => {
      const btn = el(id);
      if (!btn) return;
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-pressed', String(on));
    });
    renderCheck();
    window.tpRenderSafeHarborClauses();
  }

  window.tpSetLanguage = function tpSetLanguage(lang) {
    currentLang = lang === 'bm' ? 'bm' : 'en';
    choose(...(currentLang === 'en' ? ['tpLangEnBtn', 'tpLangBmBtn'] : ['tpLangBmBtn', 'tpLangEnBtn']));
  };

  window.tpSetPersona = function tpSetPersona(persona) {
    currentPersona = persona === 'RAKYAT' ? 'RAKYAT' : 'PRACTITIONER';
    const buttons = ['tpPersonaPractBtn', 'tpPersonaRakyatBtn'];
    choose(...(currentPersona === 'PRACTITIONER' ? buttons : buttons.reverse()));
  };

  window.tpSyncSelection = async function tpSyncSelection() {
    let text = '';
    try {
      text = await bridge.selection();
    } catch (err) {
      showToast(err.message);
    }
    el('tpSelectionPreview').textContent = text || 'Nothing is selected. Click into a clause of the contract.';
    el('tpClauseBadge').textContent = clauseName(text);
  };

  /** "5.1" or "Clause 5.1" when the text starts so. */
  function clauseName(text) {
    const m = /^\s*((?:(?:clause|section|klausa|seksyen)\s+)?\d+[A-Z]?(?:\.\d+[A-Z]?)*)\b/i.exec(text);
    return m ? m[1] : text ? 'Selection' : 'No clause';
  }

  function setProgress(stepCount, label) {
    const clamped = Math.max(0, Math.min(5, stepCount));
    const bar = el('sseProgressBar');
    if (bar) {
      bar.setAttribute('aria-valuenow', String(clamped));
      bar.querySelectorAll('.tp-sse-seg').forEach((seg, idx) => seg.classList.toggle('is-done', idx < clamped));
    }
    el('tpSseStepCount').textContent = `${clamped} / 5`;
    el('tpSseStatusText').textContent = label;
  }

  function setBusy(scope, isBusy) {
    [['selection', 'auditSelectedBtn'], ['document', 'scanFullDocBtn']].forEach(([its, id]) => {
      const btn = el(id);
      btn.disabled = isBusy;
      btn.setAttribute('aria-busy', String(isBusy && its === scope));
      const icon = btn.querySelector('svg');
      if (icon) icon.classList.toggle('tp-spin', isBusy && its === scope);
    });
  }

  /* --------------------------------------------------------------- the findings */

  function statusOf(finding) {
    if (finding.is_voluntary_guideline || finding.deontic_modality === 'VOLUNTARY_GUIDELINE') {
      return { label: 'Good practice', css: 'tp-badge-voluntary' };
    }
    if (finding.is_pre_commencement_advisory || finding.deontic_modality === 'PRE_COMMENCEMENT_ADVISORY') {
      return { label: 'Not in force yet', css: 'tp-badge-warning' };
    }
    if (finding.severity === 'LOW' && !(finding.violated_statute_ids || []).length) {
      return { label: 'No issue found', css: 'tp-badge-compliant' };
    }
    return { label: RISKS[finding.severity] || String(finding.severity), css: 'tp-badge-breach' };
  }

  function lawOf(data, nodeId) {
    const pair = (data.bilingual_provisions || []).find(p =>
      [p.en_node, p.bm_node].some(n => n && n.node_id === nodeId)
    );
    const node = (data.active_statutes || []).find(n => n.node_id === nodeId);
    return { citation: (pair || node || {}).citation || nodeId, pair: pair || null };
  }

  const lawsOf = (data, finding) => (finding.violated_statute_ids || []).map(id => lawOf(data, id));
  // Our own numbers for provisions, such as [PDPA-2010-SEC-9-V2], mean nothing to a reader.
  const readable = text => String(text || '').replace(/\s\[[A-Z0-9]+(?:-[A-Z0-9]+)+(?:, [A-Z0-9-]+)*\]/g, '');
  const citationsOf = laws => [...new Set(laws.map(law => law.citation))].join(', ');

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

  /** What the button will do to the contract, word for word. Advice changes nothing. */
  function suggestionHtml(finding, checked) {
    const edits = (finding.source && finding.source.edits) || [];
    if (edits.length) {
      const lines = edits.map(e => {
        const old = checked.words(e);
        const added = e.new_text.trim();
        return `<div>${old ? `<del>${esc(old)}</del> ` : ''}${added ? `<ins>${esc(added)}</ins>` : ''}</div>`;
      });
      return `<div class="tp-redline-box"><div class="tp-redline-label">Suggested change</div>${lines.join('')}</div>`;
    }
    if (!finding.recommended_redline) return '';
    return `<div class="tp-redline-box"><div class="tp-redline-label">Suggestion</div><div>${esc(finding.recommended_redline)}</div></div>`;
  }

  function actionsHtml(finding, idx) {
    if (!finding.source) {
      return '<div class="tp-caption">These words were not found in the contract, or are in it more than once. Make the change by hand.</div>';
    }
    const apply = finding.source.edits.length
      ? `<button type="button" class="tp-btn tp-btn-primary tp-btn-sm" data-action="apply-redline" data-finding-idx="${idx}">
                Apply Tracked Change
              </button>`
      : '';
    return `<div class="tp-card-actions">
              ${apply}
              <button type="button" class="tp-btn tp-btn-secondary tp-btn-sm" data-action="insert-comment" data-finding-idx="${idx}">
                Insert Margin Comment
              </button>
            </div>`;
  }

  function findingHtml(data, checked, finding, idx) {
    const status = statusOf(finding);
    const laws = lawsOf(data, finding);
    const lawWithText = laws.find(law => law.pair);
    const room = finding.concession_headroom;
    return `
          <article class="tp-card" data-finding-index="${idx}" data-clause-id="${esc(finding.clause_id)}">
            <div class="tp-card-head">
              <div>
                <div class="tp-card-clause">${esc(finding.clause_id)} &middot; ${esc(finding.category)}</div>
                <div class="tp-caption mono">${esc(citationsOf(laws))}</div>
              </div>
              <span class="tp-badge ${status.css} mono">${esc(status.label)}</span>
            </div>
            ${room && room.label ? `<span class="tp-headroom-badge ${room.status === 'BREACHED' ? 'is-breach' : ''} mono">${esc(room.label)}</span>` : ''}
            <div class="tp-card-rationale">${esc(readable(finding.rationale))}</div>
            ${suggestionHtml(finding, checked)}
            ${lawTextHtml(lawWithText && lawWithText.pair)}
            ${actionsHtml(finding, idx)}
          </article>`;
  }

  const messageCard = (title, label, css, text) => `
        <div class="tp-card">
          <div class="tp-card-head">
            <span class="tp-card-clause">${esc(title)}</span>
            <span class="tp-badge ${css} mono">${esc(label)}</span>
          </div>
          <div class="tp-card-rationale">${esc(text)}</div>
        </div>`;

  function renderCheck() {
    if (!lastCheck) return;
    const { data, checked, scope } = lastCheck;
    const manifest = data.attestation_manifest || {};
    el('tpPiiCount').textContent = String((data.pii_scrub && data.pii_scrub.redaction_count) || 0);
    el('tpFinOpsMyr').textContent = `RM ${Number((data.telemetry && data.telemetry.estimated_cost_myr) || 0).toFixed(4)}`;
    el('tpAttestationHash').textContent = manifest.manifest_sha256
      ? String(manifest.manifest_sha256).slice(0, 10).toUpperCase()
      : 'NONE';

    const cards = [];
    const plain = data.rakyat_summary;
    if (currentPersona === 'RAKYAT' && plain && (data.findings || []).length) {
      cards.push(messageCard('In short', data.overall_risk, 'tp-badge-neutral', currentLang === 'bm' ? plain.plain_summary_bm : plain.plain_summary_en));
    }
    (data.findings || []).forEach((finding, idx) => cards.push(findingHtml(data, checked, finding, idx)));
    if (!cards.length) {
      const what = scope === 'document' ? 'Whole document' : clauseName(checked.text);
      cards.push(
        data.is_abstained
          ? messageCard(what, 'Not checked', 'tp-badge-warning', data.abstention_reason || data.executive_summary)
          : messageCard(what, 'No issues found', 'tp-badge-compliant', data.executive_summary || 'The automated check found no issue in this text.')
      );
    }
    const list = el('tpFindingsList');
    list.innerHTML = cards.join('');
    list.querySelectorAll('button[data-action]').forEach(btn => {
      btn.addEventListener('click', () =>
        window.tpAct(btn.getAttribute('data-action'), Number(btn.getAttribute('data-finding-idx')))
      );
    });
  }

  /** What the comment in the margin says. */
  function commentOn(data, finding) {
    const malay = currentLang === 'bm';
    const edits = finding.source.edits;
    const laws = citationsOf(lawsOf(data, finding));
    return [
      `${statusOf(finding).label}: ${finding.category}`,
      readable(finding.rationale),
      !edits.length && finding.recommended_redline ? `${malay ? 'Cadangan' : 'Suggestion'}: ${finding.recommended_redline}` : '',
      laws ? `${malay ? 'Asas' : 'Basis'}: ${laws}` : ''
    ]
      .filter(Boolean)
      .join('\n');
  }

  /** Carries out what a button on a finding says, and reports what really happened. */
  window.tpAct = async function tpAct(action, idx) {
    if (!lastCheck) return;
    const { data, checked } = lastCheck;
    const finding = data.findings[idx];
    const masks = (data.pii_scrub && data.pii_scrub.placeholders) || {};
    try {
      if (action === 'apply-redline') {
        const res = await bridge.apply(checked, finding.source.edits, masks);
        showToast(res.reason || `Tracked change made: ${finding.category}`);
      } else {
        const place = finding.source.edits.find(e => e.start < e.end) || finding.source;
        await bridge.comment(checked, place, commentOn(data, finding), masks);
        showToast(`Comment added: ${finding.category}`);
      }
    } catch (err) {
      showToast(err.message);
    }
  };

  /* --------------------------------------------------------------- the exposure */

  function formatCompactMyr(val) {
    const n = Number(val || 0);
    if (!Number.isFinite(n) || n === 0) return 'RM 0';
    if (n >= 1000000) return `RM ${(n / 1000000).toFixed(1)}M`;
    if (n >= 1000) return `RM ${Math.round(n / 1000)}k`;
    return `RM ${n.toFixed(0)}`;
  }

  /** Needs the value of the contract, which only the user knows, and the whole contract. */
  window.tpRefreshExposure = async function tpRefreshExposure() {
    el('tpCapGapMyr').textContent = el('tpStampDutyMyr').textContent = '—';
    el('tpCapIllusionBadge').classList.add('hidden');
    const value = el('tpContractValue').value.replace(/[,\s]|^RM/gi, '');
    if (!lastCheck || lastCheck.scope !== 'document' || !value) return;
    if (!/^\d+(\.\d{1,2})?$/.test(value)) {
      showToast('Write the contract value as a number, such as 250000.');
      return;
    }
    try {
      const { data, checked } = lastCheck;
      const res = await api('/api/v1/exposure/calculate', {
        document_id: 'WORD-DOCUMENT',
        raw_text: checked.text,
        as_of_date: data.reference_date,
        regimes: data.regimes,
        total_contract_value_myr: value
      });
      const exposure = await res.json();
      el('tpCapGapMyr').textContent = formatCompactMyr(exposure.unhedged_exposure_gap_myr);
      if (exposure.stamp_duty_assessment) {
        el('tpStampDutyMyr').textContent = formatCompactMyr(exposure.stamp_duty_assessment.total_payable_myr);
      }
      const traps = (exposure.cap_illusion_witnesses || []).filter(w => w.illusion_type !== 'UNCAPPED_CONTRACTUAL_EXPOSURE');
      el('tpCapIllusionBadge').classList.toggle('hidden', traps.length === 0);
    } catch (err) {
      showToast(`Exposure not calculated: ${err.message}`);
    }
  };

  /* ------------------------------------------------------------------ the check */

  function inferContextualRegimes(rawText, scope) {
    const low = String(rawText || '').toLowerCase();
    const out = [];
    if (/\b(?:pdpa|act\s*709|a1727|personal\s+data|data\s+processor|commissioner)\b/.test(low)) out.push('ACT_709');
    if (/\b(?:ncii|nacsa|act\s*854|p\.u\.\s*\(a\)\s*220|cyber\s+security)\b/.test(low)) out.push('ACT_854');
    if (/\b(?:bnm|rmit|bank\s+negara|financial\s+institution)\b/.test(low)) out.push('BNM_RMIT');
    if (/\b(?:myinvois|e-?invoice|act\s*53|82c)\b/.test(low)) out.push('ACT_53');
    if (/\b(?:working\s+hours|overtime|act\s*265|employment\s+act|cap\.?\s*67|cap\.?\s*76)\b/.test(low)) out.push('ACT_265');
    if (out.length) return out;
    return scope === 'document' ? ['ACT_709', 'ACT_854', 'ACT_53', 'ACT_265'] : ['ACT_709'];
  }

  window.tpRunAudit = async function tpRunAudit(scope) {
    setBusy(scope, true);
    setProgress(0, 'Checking...');
    try {
      const checked = await bridge.read(scope);
      if (!checked.text.trim()) {
        throw new Error(scope === 'document' ? 'The document has no text.' : 'Click into a clause of the contract first.');
      }
      if (scope === 'selection') await window.tpSyncSelection();
      const data = await streamComplianceAudit({
        document_id: scope === 'document' ? 'WORD-DOCUMENT' : 'WORD-SELECTION',
        raw_text: checked.text,
        as_of_date: el('tpAsOfDate').value || todayInMalaysia(),
        territorial_scope: el('tpTerritory').value || 'All Malaysia',
        persona: currentPersona,
        language: currentLang,
        regimes: inferContextualRegimes(checked.text, scope)
      });
      lastCheck = { data, checked, scope };
      setProgress(5, 'Check complete');
      renderCheck();
      await window.tpRefreshExposure();
      window.__LEXGRAPH_TP_AUDIT_READY__ = true;
    } catch (err) {
      // The findings of an earlier check would look like the answer to this one.
      lastCheck = null;
      el('tpFindingsList').innerHTML = messageCard('This text', 'Not checked', 'tp-badge-warning', err.message || String(err));
      el('tpAttestationHash').textContent = 'NONE';
      setProgress(0, 'Not checked');
      showToast(err.message || String(err));
    } finally {
      setBusy(scope, false);
    }
  };

  /* ---------------------------------------------------------- the clause library */

  window.tpSwitchTab = async function tpSwitchTab(tabName) {
    activeTab = tabName === 'safeharbor' ? 'safeharbor' : 'findings';
    [['findings', 'tpFindingsList', 'tpTabFindingsBtn'], ['safeharbor', 'tpSafeHarborPanel', 'tpTabSafeHarborBtn']].forEach(
      ([name, panel, btn]) => {
        el(panel).classList.toggle('hidden', activeTab !== name);
        el(btn).classList.toggle('is-active', activeTab === name);
        el(btn).setAttribute('aria-selected', String(activeTab === name));
      }
    );
    if (activeTab === 'safeharbor' && safeHarborClauses.length === 0) await loadSafeHarborClauses();
  };

  async function loadSafeHarborClauses() {
    try {
      const data = await (await api('/api/v1/word-addin/safe-harbor-clauses')).json();
      safeHarborClauses = Array.isArray(data.clauses) ? data.clauses : [];
      window.tpRenderSafeHarborClauses();
    } catch (err) {
      showToast(`The clause library could not be loaded: ${err.message}`);
    }
  }

  window.tpRenderSafeHarborClauses = function tpRenderSafeHarborClauses() {
    const listEl = el('tpSafeHarborList');
    const wanted = el('tpSafeHarborRegimeFilter').value || 'ALL';
    const visible = safeHarborClauses.filter(
      c => wanted === 'ALL' || c.regime_id === wanted || (Array.isArray(c.regime_ids) && c.regime_ids.includes(wanted))
    );
    if (visible.length === 0) {
      listEl.innerHTML = '<div class="tp-empty-state"><div class="tp-empty-sub">No clause in the library deals with this law.</div></div>';
      return;
    }
    listEl.innerHTML = visible
      .map(
        c => `
          <article class="tp-sh-card" data-sh-id="${esc(c.clause_id)}">
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px;">
              <span class="tp-badge tp-badge-accent mono">${esc(c.regime_id)}</span>
              <span class="tp-caption mono">${esc(c.citation)}</span>
            </div>
            <div class="tp-sh-title">${esc(c.title)}</div>
            <div class="tp-sh-text">${esc(currentLang === 'bm' ? c.clause_bm : c.clause_en)}</div>
            <div class="tp-caption">${esc(c.note)}</div>
            <button type="button" class="tp-btn tp-btn-primary tp-insert-sh-btn" data-sh-id="${esc(c.clause_id)}" onclick="tpInsertSafeHarbor('${esc(c.clause_id)}')">
              <span>Insert Below the Selection</span>
            </button>
          </article>`
      )
      .join('');
  };

  window.tpInsertSafeHarbor = async function tpInsertSafeHarbor(clauseId) {
    const item = safeHarborClauses.find(c => c.clause_id === clauseId);
    if (!item) return;
    try {
      await bridge.insertClause({
        id: item.clause_id,
        title: item.title,
        text: currentLang === 'bm' ? item.clause_bm : item.clause_en,
        citation: item.citation
      });
      showToast(`Clause added: ${item.title}`);
    } catch (err) {
      showToast(err.message);
    }
  };

  window.addEventListener('DOMContentLoaded', async () => {
    el('tpAsOfDate').value = todayInMalaysia();
    let pause = null;
    const info = await bridge.init(() => {
      clearTimeout(pause);
      pause = setTimeout(window.tpSyncSelection, IS_VISUAL_TEST ? 0 : 200);
    });
    const [label, css] = HOST_BADGES[info.host];
    el('tpHostBadge').textContent = label;
    el('tpHostBadge').className = `tp-badge ${css} mono`;
    if (!info.tracksChanges) {
      showToast('This version of Word cannot track changes made by an add-in. You can check clauses, but not change them from here.');
    }
    await window.tpSyncSelection();
    await loadSafeHarborClauses();
    window.__LEXGRAPH_TP_READY__ = true;
  });
})();
