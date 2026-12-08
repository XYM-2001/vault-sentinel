(() => {
  'use strict';

  const urlParams = new URLSearchParams(window.location.search);
  const queryToken = urlParams.get('token');
  const metaEl = document.querySelector('meta[name="sentinel-token"]');
  const metaToken = metaEl ? metaEl.getAttribute('content') : '';
  const TOKEN = queryToken || (metaToken && metaToken !== '__SENTINEL_TOKEN__' ? metaToken : '');

  if (queryToken && window.history && window.history.replaceState) {
    urlParams.delete('token');
    const cleanQuery = urlParams.toString();
    const cleanUrl = window.location.pathname + (cleanQuery ? '?' + cleanQuery : '') + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
  }

  const state = {
    status: null,
    identity: null,
    briefing: null,
    credentials: [],
    auditEntries: [],
    hitlItems: [],
    activeRotations: [],
    activeView: 'all',
    credFilter: 'all',
    credSearch: '',
    credSort: 'risk',
    auditCat: 'all',
    auditSearch: '',
    busyHandles: new Set(),
    pendingDeleteHandle: null,
    assistedHandle: null,
    fastPollTimer: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[ch]));
  }

  function setToast(message, isError = false) {
    const toast = el('toast');
    if (!toast) return;
    toast.textContent = message;
    toast.classList.toggle('toast-error', Boolean(isError));
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ 'X-Sentinel-Token': TOKEN }, options.headers || {});
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, Object.assign({}, options, { headers }));
    if (!res.ok) {
      const rawText = await res.text();
      let detail = rawText.trim();
      if (detail) {
        try {
          const errJson = JSON.parse(detail);
          if (errJson && typeof errJson === 'object') {
            detail = errJson.detail || JSON.stringify(errJson);
          }
        } catch (_) {
          // Preserve plain-text error response
        }
      }
      throw new Error(`HTTP ${res.status}: ${detail || res.statusText || 'Request failed'}`);
    }
    return res.json();
  }

  function applyTheme(theme) {
    const chosen = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', chosen);
    const btn = el('theme-toggle-btn');
    if (btn) {
      btn.textContent = chosen === 'light' ? 'Dark Mode' : 'Light Mode';
    }
    try {
      window.localStorage.setItem('vault_sentinel_theme', chosen);
    } catch (_) {
      // Ignore storage errors in restricted contexts
    }
  }

  function initTheme() {
    let saved = 'dark';
    try {
      saved = window.localStorage.getItem('vault_sentinel_theme') || 'dark';
    } catch (_) {
      saved = 'dark';
    }
    applyTheme(saved);
  }

  function formatTimestamp(isoStr) {
    if (!isoStr) return '—';
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleString();
  }

  function credentialRiskRank(c) {
    if (c.compromised) return 0;
    const issues = c.hygiene_issues || [];
    if (issues.includes('reused_password')) return 1;
    if (issues.length > 0) return 2;
    return 3;
  }

  function isWeakCred(c) {
    const issues = c.hygiene_issues || [];
    return issues.some((iss) =>
      ['short_password', 'low_complexity', 'low_entropy', 'predictable_pattern', 'stale_password'].includes(iss)
    );
  }

  function renderStatus() {
    const st = state.status;
    if (!st) return;

    const score = typeof st.health_score === 'number' ? st.health_score : 100;
    const arc = el('health-ring-arc');
    const circumference = 238.76;
    if (arc) {
      arc.style.strokeDashoffset = String(circumference * (1 - score / 100));
      arc.classList.remove('warn', 'danger');
      if (score < 60) arc.classList.add('danger');
      else if (score < 85) arc.classList.add('warn');
    }

    el('health-score-val').textContent = String(score);
    el('health-summary').textContent =
      st.total_credentials === 0
        ? 'No credentials stored'
        : `${st.healthy_count ?? 0} of ${st.total_credentials} healthy`;
    el('last-scan-meta').textContent = st.last_scanned_at
      ? `Last scan: ${formatTimestamp(st.last_scanned_at)}`
      : 'Last scan: not run in this session';

    el('kpi-total-sub').textContent = `of ${st.total_credentials} credentials`;
    el('kpi-compromised').textContent = String(st.compromised_count);
    el('kpi-reused').textContent = String(st.reused_count);
    el('kpi-weak').textContent = String(st.weak_count);
    el('kpi-redactions').textContent = String(st.redaction_interceptions);

    const providerBadge = el('provider-badge');
    if (providerBadge) {
      const hibpLabel = st.hibp_enabled ? 'HIBP On' : 'HIBP Off';
      providerBadge.textContent = `Planner: ${st.provider_name || 'deterministic'} · ${hibpLabel}`;
    }

    const badge = el('chain-badge');
    if (badge) {
      badge.textContent = st.audit_chain_valid ? 'Audit Chain: Verified' : 'Audit Chain: TAMPERED';
      badge.className = 'badge ' + (st.audit_chain_valid ? 'ok' : 'danger');
    }

    const warningsBanner = el('warnings-banner');
    const warningsList = el('warnings-list');
    const warnings = st.warnings || [];
    if (warnings.length > 0) {
      warningsBanner.classList.remove('hidden');
      warningsList.innerHTML = warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('');
    } else {
      warningsBanner.classList.add('hidden');
      warningsList.innerHTML = '';
    }
  }

  function renderActiveRotations() {
    const bar = el('active-rotations-bar');
    const list = el('active-rotations-list');
    const items = state.activeRotations || [];
    if (!items.length) {
      bar.classList.add('hidden');
      list.innerHTML = '';
      return;
    }
    bar.classList.remove('hidden');
    list.innerHTML = items.map((ev) => `
      <div class="activity-row">
        <div>
          <code>${escapeHtml(ev.handle)}</code>
          <span class="badge neutral">${escapeHtml(ev.stage)}</span>
          <span>${escapeHtml(ev.message)}</span>
        </div>
        <span class="sub tabular">${ev.max_steps ? `Step ${escapeHtml(ev.step)}/${escapeHtml(ev.max_steps)}` : ''}</span>
      </div>
    `).join('');
  }

  function renderHitl() {
    const items = state.hitlItems || [];
    const banner = el('hitl-banner');
    const container = el('hitl-items');
    if (!items.length) {
      banner.classList.add('hidden');
      container.innerHTML = '';
      return;
    }
    banner.classList.remove('hidden');
    container.innerHTML = items.map((p) => `
      <div class="hitl-row" data-hitl-id="${escapeHtml(p.request_id)}">
        <div>
          <code>${escapeHtml(p.handle)}</code>
          <span class="badge warn">${escapeHtml(p.reason)}</span>
          <span>${escapeHtml(p.message)}</span>
          <div class="sub mono">${escapeHtml(p.current_url || '')}</div>
        </div>
        <div class="hitl-controls">
          <input type="password" id="otp-${escapeHtml(p.request_id)}" placeholder="Optional 2FA / OTP code" autocomplete="one-time-code" />
          <button type="button" class="btn btn-ghost btn-sm" data-hitl-toggle="${escapeHtml(p.request_id)}">Show</button>
          <button type="button" class="btn btn-primary btn-sm" data-hitl-action="approve" data-request-id="${escapeHtml(p.request_id)}">Approve / Resume</button>
          <button type="button" class="btn btn-danger btn-sm" data-hitl-action="abort" data-request-id="${escapeHtml(p.request_id)}">Abort</button>
        </div>
      </div>
    `).join('');
  }

  function updateFilterCounts() {
    const creds = state.credentials;
    el('count-all').textContent = String(creds.length);
    el('count-compromised').textContent = String(creds.filter((c) => c.compromised).length);
    el('count-reused').textContent = String(creds.filter((c) => (c.hygiene_issues || []).includes('reused_password')).length);
    el('count-weak').textContent = String(creds.filter(isWeakCred).length);
    el('count-healthy').textContent = String(creds.filter((c) => !c.compromised && !(c.hygiene_issues || []).length).length);
  }

  function renderCredentials() {
    updateFilterCounts();
    const creds = state.credentials;
    const emptyState = el('cred-empty-state');
    const tableWrap = el('cred-table-wrap');
    const tbody = el('cred-rows');

    if (creds.length === 0) {
      emptyState.classList.remove('hidden');
      tableWrap.classList.add('hidden');
      tbody.innerHTML = '';
      return;
    }

    emptyState.classList.add('hidden');
    tableWrap.classList.remove('hidden');

    const q = state.credSearch.trim().toLowerCase();
    let filtered = creds.filter((c) => {
      if (state.credFilter === 'compromised' && !c.compromised) return false;
      if (state.credFilter === 'reused' && !(c.hygiene_issues || []).includes('reused_password')) return false;
      if (state.credFilter === 'weak' && !isWeakCred(c)) return false;
      if (state.credFilter === 'healthy' && (c.compromised || (c.hygiene_issues || []).length > 0)) return false;
      if (!q) return true;
      const haystack = [
        c.handle,
        c.site_name,
        c.login_url,
        c.username_masked,
        ...(c.allowed_domains || []),
        ...(c.hygiene_issues || []),
      ].join(' ').toLowerCase();
      return haystack.includes(q);
    });

    filtered = filtered.slice().sort((a, b) => {
      if (state.credSort === 'site') {
        return String(a.site_name).localeCompare(String(b.site_name));
      }
      if (state.credSort === 'rotated') {
        return String(b.last_rotated_at || '').localeCompare(String(a.last_rotated_at || ''));
      }
      const rankDiff = credentialRiskRank(a) - credentialRiskRank(b);
      if (rankDiff !== 0) return rankDiff;
      return String(a.site_name).localeCompare(String(b.site_name));
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="sub">No credentials match your active filter or search query.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((c) => {
      const badges = [];
      if (c.compromised) {
        const label = c.breach_count ? `Compromised (${c.breach_count})` : 'Compromised (alert)';
        badges.push(`<span class="badge danger">${escapeHtml(label)}</span>`);
      }
      for (const iss of c.hygiene_issues || []) {
        badges.push(`<span class="badge warn">${escapeHtml(iss)}</span>`);
      }
      if (c.has_pending_rotation) {
        badges.push('<span class="badge neutral">Rotation Pending</span>');
      }
      if (!badges.length) {
        badges.push('<span class="badge ok">Healthy</span>');
      }

      const isBusy = state.busyHandles.has(c.handle) || state.activeRotations.some((r) => r.handle === c.handle);
      const disabledAttr = isBusy ? 'disabled' : '';

      return `<tr data-handle="${escapeHtml(c.handle)}">
        <td><code>${escapeHtml(c.handle)}</code></td>
        <td>
          <div class="site-cell">
            <span class="site-name">${escapeHtml(c.site_name)}</span>
            <span class="site-url">${escapeHtml(c.login_url)}</span>
          </div>
        </td>
        <td><code>${escapeHtml(c.username_masked)}</code></td>
        <td><span class="mono">${escapeHtml((c.allowed_domains || []).join(', '))}</span></td>
        <td>${badges.join('')}</td>
        <td class="col-actions">
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-cred-action="dry-run" data-handle="${escapeHtml(c.handle)}" ${disabledAttr}>Dry-Run</button>
            <button type="button" class="btn btn-primary btn-sm" data-cred-action="rotate" data-handle="${escapeHtml(c.handle)}" ${disabledAttr}>${isBusy ? 'Rotating…' : 'Rotate'}</button>
            <button type="button" class="btn btn-secondary btn-sm" data-cred-action="assisted" data-handle="${escapeHtml(c.handle)}" ${disabledAttr}>Assisted</button>
            <button type="button" class="btn btn-ghost btn-sm" data-cred-action="edit" data-handle="${escapeHtml(c.handle)}" ${disabledAttr}>Edit</button>
            <button type="button" class="btn btn-ghost btn-sm" data-cred-action="delete" data-handle="${escapeHtml(c.handle)}" ${disabledAttr}>Delete</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  function renderAudit() {
    const tbody = el('audit-rows');
    const q = state.auditSearch.trim().toLowerCase();
    const cat = state.auditCat;

    const rows = (state.auditEntries || []).slice().reverse().filter((e) => {
      const evType = String(e.event_type || '');
      if (cat !== 'all') {
        if (cat === 'security' && !evType.startsWith('security.') && !evType.startsWith('agent.hitl')) return false;
        if (cat === 'rotation' && !evType.startsWith('rotation.') && !evType.startsWith('browser.')) return false;
        if (cat === 'daemon' && !evType.startsWith('daemon.') && !evType.startsWith('alerts.')) return false;
        if (cat === 'vault' && !evType.startsWith('vault.')) return false;
      }
      if (!q) return true;
      const blob = `${evType} ${e.handle || ''} ${JSON.stringify(e.details || {})}`.toLowerCase();
      return blob.includes(q);
    });

    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="sub">No audit log events match this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = rows.map((e) => {
      const detailsJson = JSON.stringify(e.details || {});
      const isLong = detailsJson.length > 72;
      const detailsHtml = isLong
        ? `<details><summary class="details-summary">View details (${detailsJson.length} B)</summary><code>${escapeHtml(detailsJson)}</code></details>`
        : `<code>${escapeHtml(detailsJson)}</code>`;
      return `<tr>
        <td class="tabular">${escapeHtml(e.seq)}</td>
        <td class="sub tabular">${escapeHtml(formatTimestamp(e.timestamp))}</td>
        <td><code>${escapeHtml(e.event_type)}</code></td>
        <td>${e.handle ? `<code>${escapeHtml(e.handle)}</code>` : '—'}</td>
        <td>${detailsHtml}</td>
      </tr>`;
    }).join('');
  }

  function updateFastPolling() {
    const shouldPollFast =
      state.busyHandles.size > 0 ||
      state.activeRotations.length > 0 ||
      state.hitlItems.length > 0;

    if (shouldPollFast && !state.fastPollTimer) {
      state.fastPollTimer = window.setInterval(async () => {
        try {
          const [hitl, active] = await Promise.all([
            api('/api/hitl'),
            api('/api/rotations/active'),
          ]);
          state.hitlItems = hitl;
          state.activeRotations = active;
          renderHitl();
          renderActiveRotations();
        } catch (_) {
          // Non-fatal background poll error
        }
      }, 750);
    } else if (!shouldPollFast && state.fastPollTimer) {
      window.clearInterval(state.fastPollTimer);
      state.fastPollTimer = null;
    }
  }

  function renderIdentity() {
    const id = state.identity;
    if (!id) return;
    const scoreBadge = el('identity-score-badge');
    if (scoreBadge) {
      const s = Number(id.identity_score ?? 0);
      scoreBadge.textContent = `Identity Score: ${s}/100`;
      scoreBadge.className = s >= 80 ? 'badge ok' : (s >= 50 ? 'badge warn' : 'badge danger');
    }
    const summaryEl = el('identity-profile-summary');
    if (summaryEl) {
      const p = id.profile || {};
      if (p.configured) {
        const parts = [
          p.full_name_masked || 'Name set',
          (p.phones_masked || []).length ? `Phones: ${p.phones_masked.join(', ')}` : 'No phone',
          (p.emails_masked || []).length ? `Emails: ${p.emails_masked.join(', ')}` : 'No email',
        ];
        summaryEl.textContent = `Protected Profile (Masked): ${parts.join(' · ')} · Spam incidents: ${id.spam_incidents_count || 0}`;
      } else {
        summaryEl.textContent = 'Encrypted identity profile not configured yet. Click "Identity Profile" (or run vault-sentinel identity setup) to protect your name & phone.';
      }
    }
    const brokersSumEl = el('identity-brokers-summary');
    if (brokersSumEl) {
      brokersSumEl.textContent = `Brokers cleared: ${id.brokers_removed || 0} / ${id.brokers_total || 0} · Open exposures: ${id.open_exposures || 0}`;
    }

    const expWrap = el('identity-exposures-wrap');
    if (expWrap) {
      const openExps = (id.exposures || []).filter((e) => e.status === 'open' || e.status === 'in_progress');
      if (!openExps.length) {
        expWrap.innerHTML = '<div class="sub">No open identity exposures detected yet. Log a spam call or click "Scan Identity" to correlate breached accounts.</div>';
      } else {
        expWrap.innerHTML = openExps.slice(0, 8).map((e) => {
          const cls = e.severity === 'critical' || e.severity === 'high' ? 'danger' : 'warn';
          return `<div class="activity-row">
            <div>
              <span class="badge ${cls}">${escapeHtml(String(e.severity || '').toUpperCase())}</span>
              <strong>${escapeHtml(e.source_name)}</strong>
              <div class="sub">${escapeHtml(e.summary)}</div>
            </div>
            <span class="badge neutral">${escapeHtml((e.exposed_fields || []).join(', '))}</span>
          </div>`;
        }).join('');
      }
    }

    const defWrap = el('identity-defenses-list');
    if (defWrap) {
      defWrap.innerHTML = (id.defense_items || []).map((d) => {
        const portalLink = d.portal_url
          ? `<a class="btn btn-ghost btn-sm" href="${escapeHtml(d.portal_url)}" target="_blank" rel="noopener noreferrer">Open Portal</a>`
          : '';
        return `<div class="activity-row">
          <label class="toggle-inline">
            <input type="checkbox" data-defense-key="${escapeHtml(d.key)}" ${d.enabled ? 'checked' : ''} />
            <span><strong>${escapeHtml(d.title)}</strong></span>
          </label>
          <div class="controls-right">
            <span class="badge ${d.enabled ? 'ok' : 'warn'}">${d.enabled ? 'Enabled' : 'Pending'}</span>
            ${portalLink}
          </div>
        </div>`;
      }).join('');
    }

    const brokerBody = el('identity-broker-rows');
    if (brokerBody) {
      const statuses = ['unverified', 'listed', 'opt_out_in_progress', 'verification_pending', 'removed', 'recheck_due', 'not_listed'];
      brokerBody.innerHTML = (id.brokers || []).map((b) => {
        const tierCls = b.risk_tier === 'critical' ? 'danger' : (b.risk_tier === 'high' ? 'warn' : 'neutral');
        const opts = statuses.map((st) =>
          `<option value="${escapeHtml(st)}" ${b.status === st ? 'selected' : ''}>${escapeHtml(st)}</option>`
        ).join('');
        return `<tr>
          <td><strong>${escapeHtml(b.name)}</strong><div class="sub">${escapeHtml(b.spam_call_note || '')}</div></td>
          <td><span class="badge ${tierCls}">${escapeHtml(String(b.risk_tier || '').toUpperCase())}</span></td>
          <td class="sub">${escapeHtml(b.verification_method || '')}</td>
          <td><select class="input-control" data-broker-status="${escapeHtml(b.broker_id)}">${opts}</select></td>
          <td class="col-actions">
            <div class="row-actions">
              <a class="btn btn-secondary btn-sm" href="${escapeHtml(b.opt_out_url)}" target="_blank" rel="noopener noreferrer">Opt-Out</a>
              <button type="button" class="btn btn-ghost btn-sm" data-id-copy="ccpa_letter" data-broker-id="${escapeHtml(b.broker_id)}">Copy CCPA</button>
            </div>
          </td>
        </tr>`;
      }).join('');
    }
  }

  function applyView(view) {
    state.activeView = view || 'all';
    const tabs = el('view-tabs');
    if (tabs) {
      tabs.querySelectorAll('button[data-view]').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-view') === state.activeView);
      });
    }
    document.querySelectorAll('section[data-view-panel]').forEach((sec) => {
      const panelName = sec.getAttribute('data-view-panel');
      const shouldHide = state.activeView !== 'all' && panelName !== state.activeView;
      sec.classList.toggle('hidden', shouldHide);
    });
  }

  function renderBriefing() {
    const b = state.briefing;
    if (!b) return;
    const scoreBadge = el('combined-score-badge');
    if (scoreBadge) {
      const s = Number(b.combined_score ?? 0);
      scoreBadge.textContent = `Combined Score: ${s}/100`;
      scoreBadge.className = s >= 80 ? 'badge ok' : (s >= 55 ? 'badge warn' : 'badge danger');
    }
    const summaryEl = el('briefing-summary');
    if (summaryEl) {
      const auditTxt = b.audit_chain_valid ? 'Audit Verified' : 'Audit TAMPERED';
      summaryEl.textContent =
        `Vault Health ${b.vault_health_score}/100 · Identity Shield ${b.identity_score}/100 · ${auditTxt} · ${(b.top_actions || []).length} prioritized action(s)`;
    }
    const listEl = el('briefing-actions-list');
    if (!listEl) return;
    const actions = (b.top_actions || []).slice(0, 6);
    if (!actions.length) {
      listEl.innerHTML = '<div class="sub">All clear — no urgent credential rotations or identity actions pending.</div>';
      return;
    }
    listEl.innerHTML = actions.map((act) => {
      const sevCls = act.severity === 'critical' || act.severity === 'high' ? 'danger' : 'warn';
      const domLabel = act.domain === 'credential' ? 'CREDENTIAL' : 'IDENTITY';
      let controls = '';
      if (act.domain === 'credential' && act.handle) {
        controls = `
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-briefing-assisted="${escapeHtml(act.handle)}">Assisted</button>
            <button type="button" class="btn btn-primary btn-sm" data-briefing-rotate="${escapeHtml(act.handle)}">Rotate</button>
          </div>`;
      } else {
        const parts = [];
        if (act.broker_id) {
          parts.push(`<button type="button" class="btn btn-ghost btn-sm" data-id-copy="full_name" data-broker-id="${escapeHtml(act.broker_id)}">Copy Name</button>`);
        }
        if (act.portal_url) {
          parts.push(`<a class="btn btn-secondary btn-sm" href="${escapeHtml(act.portal_url)}" target="_blank" rel="noopener noreferrer">Open Portal</a>`);
        }
        controls = `<div class="row-actions">${parts.join('')}</div>`;
      }
      return `<div class="activity-row">
        <div>
          <span class="badge ${sevCls}">${escapeHtml(String(act.severity || '').toUpperCase())} ${escapeHtml(act.priority_score)}</span>
          <span class="badge neutral">${domLabel}</span>
          <strong>${escapeHtml(act.title)}</strong>
          <div class="sub">${escapeHtml(act.reason)}</div>
        </div>
        ${controls}
      </div>`;
    }).join('');
  }

  async function copyIdentityFieldLocal(field, brokerId) {
    try {
      const res = await api('/api/identity/clipboard/copy', {
        method: 'POST',
        body: JSON.stringify({
          field,
          broker_id: brokerId || null,
        }),
      });
      if (res.clipboard_loaded) {
        setToast(`Copied ${res.copied_label} to local OS clipboard (auto-clears in ${res.clipboard_ttl_seconds}s).`);
      } else {
        setToast(`Clipboard unavailable: ${res.clipboard_warning || 'no OS clipboard tool detected'}`, true);
      }
    } catch (err) {
      setToast('Local copy error: ' + err.message, true);
    }
  }

  async function startAssistedRotation(handle) {
    try {
      const res = await api(`/api/credentials/${encodeURIComponent(handle)}/assisted/start`, {
        method: 'POST',
        body: JSON.stringify({ copy_to_clipboard: true }),
      });
      state.assistedHandle = handle;
      el('assisted-modal-title').textContent = `Assisted Rotation — ${res.site_name}`;
      el('assisted-meta').textContent =
        `Handle ${res.handle} (${res.username_masked}). Sign in and change the password in your real browser, then commit below.`;
      el('assisted-target-url').textContent = res.target_url || '';
      const openLink = el('assisted-open-link');
      if (openLink) openLink.setAttribute('href', res.target_url || '#');
      el('assisted-status').textContent = res.clipboard_loaded
        ? `Staged strong new password & copied to local OS clipboard (auto-clears in ${res.clipboard_ttl_seconds}s).`
        : `Staged strong new password locally (${res.clipboard_warning || 'clipboard unavailable'}).`;
      el('assisted-modal').showModal();
      await refreshAll();
    } catch (err) {
      setToast('Assisted rotation error: ' + err.message, true);
    }
  }

  async function assistedCopySlot(slot, regenerate = false) {
    const handle = state.assistedHandle;
    if (!handle) return;
    try {
      const res = await api(`/api/credentials/${encodeURIComponent(handle)}/assisted/copy`, {
        method: 'POST',
        body: JSON.stringify({ slot, regenerate }),
      });
      const label = regenerate ? 'regenerated new password' : slot.replace('_', ' ');
      const msg = res.clipboard_loaded
        ? `Copied ${label} to local OS clipboard (auto-clears in ${res.clipboard_ttl_seconds}s).`
        : `Clipboard unavailable: ${res.clipboard_warning || 'not supported'}`;
      el('assisted-status').textContent = msg;
      setToast(msg, !res.clipboard_loaded);
    } catch (err) {
      el('assisted-status').textContent = 'Copy error: ' + err.message;
      setToast('Copy error: ' + err.message, true);
    }
  }

  async function finishAssistedRotation(success) {
    const handle = state.assistedHandle;
    if (!handle) {
      el('assisted-modal').close();
      return;
    }
    try {
      const res = await api(`/api/credentials/${encodeURIComponent(handle)}/assisted/finish`, {
        method: 'POST',
        body: JSON.stringify({ success }),
      });
      state.assistedHandle = null;
      el('assisted-modal').close();
      setToast(
        success
          ? `Committed new password for ${handle} (old password archived; clipboard cleared).`
          : `Aborted assisted rotation for ${handle} (previous password preserved; clipboard cleared).`
      );
      await refreshAll();
    } catch (err) {
      setToast('Finish error: ' + err.message, true);
    }
  }

  async function refreshAll() {
    const [status, credentials, hitl, audit, identity, briefing] = await Promise.all([
      api('/api/status'),
      api('/api/credentials'),
      api('/api/hitl'),
      api('/api/audit?limit=100'),
      api('/api/identity/status'),
      api('/api/briefing'),
    ]);
    state.status = status;
    state.credentials = credentials;
    state.hitlItems = hitl;
    state.activeRotations = status.active_rotations || [];
    state.auditEntries = audit.entries || [];
    state.identity = identity;
    state.briefing = briefing;

    renderStatus();
    renderBriefing();
    renderActiveRotations();
    renderHitl();
    renderCredentials();
    renderIdentity();
    renderAudit();
    updateFastPolling();
  }

  async function triggerScan() {
    const btn = el('scan-btn');
    if (btn) btn.disabled = true;
    setToast('Running zero-knowledge HIBP & hygiene scan…');
    try {
      const rep = await api('/api/scan', { method: 'POST' });
      const warnCount = (rep.warnings || []).length;
      const warnSuffix = warnCount ? ` (${warnCount} warning)` : '';
      setToast(`Scan finished: ${rep.findings.length} finding(s) across ${rep.total_credentials} credential(s)${warnSuffix}.`);
      await refreshAll();
    } catch (err) {
      setToast('Scan failed: ' + err.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function rotateCred(handle, dryRun) {
    state.busyHandles.add(handle);
    renderCredentials();
    updateFastPolling();
    setToast(`${dryRun ? 'Dry-run' : 'Blind rotation'} started for ${handle}…`);
    const verifyRelogin = Boolean(el('verify-relogin-toggle') && el('verify-relogin-toggle').checked);
    try {
      const res = await api(`/api/rotate/${encodeURIComponent(handle)}`, {
        method: 'POST',
        body: JSON.stringify({ dry_run: dryRun, verify_relogin: verifyRelogin }),
      });
      setToast(`${handle}: ${res.status} — ${res.message}`, res.status === 'failed');
    } catch (err) {
      setToast('Rotation error: ' + err.message, true);
    } finally {
      state.busyHandles.delete(handle);
      await refreshAll().catch(() => {});
    }
  }

  async function respondHitl(requestId, decision) {
    const otpInput = el(`otp-${requestId}`);
    const otp = otpInput ? otpInput.value : '';
    try {
      await api(`/api/hitl/${encodeURIComponent(requestId)}/respond`, {
        method: 'POST',
        body: JSON.stringify({ decision, otp: otp || null }),
      });
      setToast(`HITL ${requestId} -> ${decision}`);
      await refreshAll();
    } catch (err) {
      setToast('HITL response error: ' + err.message, true);
    }
  }

  function openAddModal() {
    el('cred-modal-title').textContent = 'Add Credential';
    el('cred-edit-handle').value = '';
    el('cred-secret-fields').classList.remove('hidden');
    el('cred-site-name').value = '';
    el('cred-login-url').value = '';
    el('cred-change-url').value = '';
    el('cred-username').value = '';
    el('cred-gen-pw').checked = true;
    el('cred-manual-pw-wrap').classList.add('hidden');
    el('cred-password').value = '';
    el('cred-domains').value = '';
    el('cred-notes').value = '';
    el('cred-modal').showModal();
  }

  function openEditModal(handle) {
    const cred = state.credentials.find((c) => c.handle === handle);
    if (!cred) return;
    el('cred-modal-title').textContent = `Edit ${cred.site_name} (${handle})`;
    el('cred-edit-handle').value = handle;
    el('cred-secret-fields').classList.add('hidden');
    el('cred-site-name').value = cred.site_name || '';
    el('cred-login-url').value = cred.login_url || '';
    el('cred-change-url').value = cred.change_password_url || '';
    el('cred-domains').value = (cred.allowed_domains || []).join(', ');
    el('cred-notes').value = '';
    el('cred-modal').showModal();
  }

  async function submitCredForm(ev) {
    ev.preventDefault();
    const editHandle = el('cred-edit-handle').value.trim();
    const siteName = el('cred-site-name').value.trim();
    const loginUrl = el('cred-login-url').value.trim();
    const changeUrl = el('cred-change-url').value.trim();
    const domainsRaw = el('cred-domains').value.trim();
    const notes = el('cred-notes').value.trim();
    const allowedDomains = domainsRaw
      ? domainsRaw.split(',').map((s) => s.trim()).filter(Boolean)
      : null;

    try {
      if (editHandle) {
        const body = {
          site_name: siteName,
          login_url: loginUrl,
          change_password_url: changeUrl || null,
        };
        if (allowedDomains !== null) body.allowed_domains = allowedDomains;
        if (notes) body.notes_redacted = notes;
        await api(`/api/credentials/${encodeURIComponent(editHandle)}`, {
          method: 'PATCH',
          body: JSON.stringify(body),
        });
        setToast(`Updated ${editHandle}.`);
      } else {
        const genPw = el('cred-gen-pw').checked;
        const username = el('cred-username').value.trim();
        const password = el('cred-password').value;
        const body = {
          site_name: siteName,
          login_url: loginUrl,
          change_password_url: changeUrl || null,
          username,
          generate_password: genPw,
          password: genPw ? null : password,
          allowed_domains: allowedDomains,
          notes_redacted: notes,
        };
        const created = await api('/api/credentials', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        setToast(`Added ${created.handle} (${created.site_name}).`);
      }
      el('cred-modal').close();
      await refreshAll();
    } catch (err) {
      setToast('Failed to save credential: ' + err.message, true);
    }
  }

  function openDeleteModal(handle) {
    const cred = state.credentials.find((c) => c.handle === handle);
    state.pendingDeleteHandle = handle;
    el('delete-modal-desc').textContent = cred
      ? `Delete ${cred.site_name} (${handle}) from the encrypted vault?`
      : `Delete ${handle} from the encrypted vault?`;
    el('delete-modal').showModal();
  }

  async function confirmDelete() {
    const handle = state.pendingDeleteHandle;
    if (!handle) return;
    try {
      await api(`/api/credentials/${encodeURIComponent(handle)}`, { method: 'DELETE' });
      el('delete-modal').close();
      state.pendingDeleteHandle = null;
      setToast(`Deleted ${handle}.`);
      await refreshAll();
    } catch (err) {
      setToast('Delete failed: ' + err.message, true);
    }
  }

  function switchImportTab(mode) {
    const isCsv = mode === 'csv';
    el('tab-csv-btn').classList.toggle('active', isCsv);
    el('tab-eml-btn').classList.toggle('active', !isCsv);
    el('import-csv-pane').classList.toggle('hidden', !isCsv);
    el('import-eml-pane').classList.toggle('hidden', isCsv);
  }

  async function submitCsvImport() {
    const csvText = el('csv-text-input').value;
    if (!csvText.trim()) {
      el('csv-import-result').textContent = 'Select a CSV file or paste CSV content first.';
      return;
    }
    try {
      const summary = await api('/api/import/csv', {
        method: 'POST',
        body: JSON.stringify({ csv_text: csvText }),
      });
      el('csv-text-input').value = '';
      el('csv-file-input').value = '';
      el('csv-import-result').textContent =
        `Imported ${summary.imported_count} credential(s) (duplicates=${summary.skipped_duplicates}, invalid=${summary.skipped_invalid}).`;
      setToast(`CSV imported: ${summary.imported_count} new credential(s).`);
      await refreshAll();
    } catch (err) {
      el('csv-import-result').textContent = 'Import error: ' + err.message;
    }
  }

  async function submitEmlParse() {
    const emlText = el('eml-text-input').value;
    if (!emlText.trim()) {
      el('eml-parse-result').textContent = 'Select a .eml file or paste raw email text first.';
      return;
    }
    try {
      const res = await api('/api/alerts/parse', {
        method: 'POST',
        body: JSON.stringify({ eml_text: emlText }),
      });
      if (!res.detected) {
        el('eml-parse-result').textContent = 'No security or breach alert detected in email.';
        return;
      }
      const matchedCount = (res.matched_findings || []).length;
      el('eml-parse-result').textContent =
        `Detected ${res.alert.alert_type} across domains [${(res.alert.affected_domains || []).join(', ')}]; matched ${matchedCount} vault handle(s).`;
      setToast(`Alert parsed: ${matchedCount} vault credential(s) flagged.`);
      await refreshAll();
    } catch (err) {
      el('eml-parse-result').textContent = 'Alert parse error: ' + err.message;
    }
  }

  async function loadRemediationPlan() {
    const minSev = el('remediation-min-severity').value || 'high';
    const summaryEl = el('remediation-summary');
    const listEl = el('remediation-items');
    summaryEl.textContent = 'Calculating risk triage…';
    listEl.innerHTML = '';
    try {
      const plan = await api(`/api/remediation/plan?min_severity=${encodeURIComponent(minSev)}`);
      summaryEl.textContent = `${plan.actionable_count} target(s) · Health ${plan.health_score_before}/100`;
      const items = plan.items || [];
      el('remediation-dryrun-btn').disabled = items.length === 0;
      el('remediation-run-btn').disabled = items.length === 0;
      if (!items.length) {
        listEl.innerHTML = '<div class="sub">No credentials require remediation at this severity threshold.</div>';
        return;
      }
      listEl.innerHTML = items.map((it) => {
        const badgeCls = it.severity === 'critical' || it.severity === 'high' ? 'danger' : 'warn';
        return `<div class="activity-row">
          <div>
            <span class="badge ${badgeCls}">${escapeHtml(it.severity.toUpperCase())} ${escapeHtml(it.priority_score)}</span>
            <strong>${escapeHtml(it.site_name)}</strong>
            <code>${escapeHtml(it.handle)}</code>
            <div class="sub">${escapeHtml((it.reasons || []).join(' · '))}</div>
          </div>
          <span class="badge neutral">${escapeHtml(it.recommended_action)}</span>
        </div>`;
      }).join('');
    } catch (err) {
      summaryEl.textContent = 'Failed to load plan: ' + err.message;
    }
  }

  async function runRemediationCampaign(dryRun) {
    const minSev = el('remediation-min-severity').value || 'high';
    const verifyRelogin = Boolean(el('verify-relogin-toggle') && el('verify-relogin-toggle').checked);
    el('remediation-modal').close();
    state.busyHandles.add('__campaign__');
    updateFastPolling();
    setToast(`Autonomous ${dryRun ? 'dry-run' : 'remediation'} campaign started (min_severity=${minSev})…`);
    try {
      const rep = await api('/api/remediation/run', {
        method: 'POST',
        body: JSON.stringify({
          min_severity: minSev,
          dry_run: dryRun,
          verify_relogin: verifyRelogin,
        }),
      });
      setToast(
        `Campaign done: rotated=${rep.rotated}, dry_run=${rep.dry_run}, aborted=${rep.aborted}, failed=${rep.failed} (Health ${rep.health_score_before} -> ${rep.health_score_after}).`,
        rep.failed > 0
      );
    } catch (err) {
      setToast('Remediation campaign error: ' + err.message, true);
    } finally {
      state.busyHandles.delete('__campaign__');
      await refreshAll().catch(() => {});
    }
  }

  function wireEvents() {
    initTheme();

    el('theme-toggle-btn').addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme');
      applyTheme(current === 'light' ? 'dark' : 'light');
    });

    el('scan-btn').addEventListener('click', triggerScan);
    el('remediate-btn').addEventListener('click', () => {
      el('remediation-modal').showModal();
      loadRemediationPlan();
    });
    el('remediation-modal-close').addEventListener('click', () => el('remediation-modal').close());
    el('remediation-min-severity').addEventListener('change', loadRemediationPlan);
    el('remediation-dryrun-btn').addEventListener('click', () => runRemediationCampaign(true));
    el('remediation-run-btn').addEventListener('click', () => runRemediationCampaign(false));
    el('refresh-btn').addEventListener('click', () => {
      refreshAll().catch((err) => setToast('Refresh error: ' + err.message, true));
    });
    el('add-cred-btn').addEventListener('click', openAddModal);
    el('empty-add-btn').addEventListener('click', openAddModal);
    el('import-btn').addEventListener('click', () => {
      switchImportTab('csv');
      el('csv-import-result').textContent = '';
      el('eml-parse-result').textContent = '';
      el('import-modal').showModal();
    });
    el('empty-import-btn').addEventListener('click', () => {
      switchImportTab('csv');
      el('import-modal').showModal();
    });

    el('cred-gen-pw').addEventListener('change', (ev) => {
      el('cred-manual-pw-wrap').classList.toggle('hidden', ev.target.checked);
    });
    el('cred-form').addEventListener('submit', submitCredForm);
    el('cred-modal-close').addEventListener('click', () => el('cred-modal').close());
    el('cred-modal-cancel').addEventListener('click', () => el('cred-modal').close());

    el('import-modal-close').addEventListener('click', () => el('import-modal').close());
    el('tab-csv-btn').addEventListener('click', () => switchImportTab('csv'));
    el('tab-eml-btn').addEventListener('click', () => switchImportTab('eml'));
    el('csv-file-input').addEventListener('change', async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      if (file) el('csv-text-input').value = await file.text();
    });
    el('eml-file-input').addEventListener('change', async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      if (file) el('eml-text-input').value = await file.text();
    });
    el('csv-import-submit').addEventListener('click', submitCsvImport);
    el('eml-parse-submit').addEventListener('click', submitEmlParse);

    el('delete-modal-close').addEventListener('click', () => el('delete-modal').close());
    el('delete-modal-cancel').addEventListener('click', () => el('delete-modal').close());
    el('delete-modal-confirm').addEventListener('click', confirmDelete);

    el('cred-filters').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-filter]');
      if (!btn) return;
      state.credFilter = btn.getAttribute('data-filter') || 'all';
      el('cred-filters').querySelectorAll('button[data-filter]').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderCredentials();
    });

    el('cred-search').addEventListener('input', (ev) => {
      state.credSearch = ev.target.value;
      renderCredentials();
    });

    el('cred-sort').addEventListener('change', (ev) => {
      state.credSort = ev.target.value;
      renderCredentials();
    });

    el('cred-rows').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-cred-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-cred-action');
      const handle = btn.getAttribute('data-handle');
      if (!handle) return;
      if (action === 'dry-run') rotateCred(handle, true);
      else if (action === 'rotate') rotateCred(handle, false);
      else if (action === 'assisted') startAssistedRotation(handle);
      else if (action === 'edit') openEditModal(handle);
      else if (action === 'delete') openDeleteModal(handle);
    });

    el('hitl-items').addEventListener('click', (ev) => {
      const toggleBtn = ev.target.closest('button[data-hitl-toggle]');
      if (toggleBtn) {
        const reqId = toggleBtn.getAttribute('data-hitl-toggle');
        const input = el(`otp-${reqId}`);
        if (input) {
          const showing = input.type === 'text';
          input.type = showing ? 'password' : 'text';
          toggleBtn.textContent = showing ? 'Show' : 'Hide';
        }
        return;
      }
      const actionBtn = ev.target.closest('button[data-hitl-action]');
      if (!actionBtn) return;
      const decision = actionBtn.getAttribute('data-hitl-action');
      const reqId = actionBtn.getAttribute('data-request-id');
      if (reqId && decision) respondHitl(reqId, decision);
    });

    el('audit-filters').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-audit-cat]');
      if (!btn) return;
      state.auditCat = btn.getAttribute('data-audit-cat') || 'all';
      el('audit-filters').querySelectorAll('button[data-audit-cat]').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderAudit();
    });

    el('audit-search').addEventListener('input', (ev) => {
      state.auditSearch = ev.target.value;
      renderAudit();
    });

    const idScanBtn = el('identity-scan-btn');
    if (idScanBtn) {
      idScanBtn.addEventListener('click', async () => {
        idScanBtn.disabled = true;
        setToast('Running zero-knowledge Identity Shield exposure scan…');
        try {
          const rep = await api('/api/identity/scan', { method: 'POST' });
          setToast(`Identity scan finished: score=${rep.identity_score}/100, open_exposures=${rep.open_exposures}.`);
          await refreshAll();
        } catch (err) {
          setToast('Identity scan failed: ' + err.message, true);
        } finally {
          idScanBtn.disabled = false;
        }
      });
    }

    const idProfBtn = el('identity-profile-btn');
    if (idProfBtn) {
      idProfBtn.addEventListener('click', () => el('identity-profile-modal').showModal());
    }
    const idProfClose = el('identity-profile-close');
    if (idProfClose) idProfClose.addEventListener('click', () => el('identity-profile-modal').close());
    const idProfCancel = el('identity-profile-cancel');
    if (idProfCancel) idProfCancel.addEventListener('click', () => el('identity-profile-modal').close());
    const idProfForm = el('identity-profile-form');
    if (idProfForm) {
      idProfForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const phones = el('id-phones').value.split(',').map((s) => s.trim()).filter(Boolean);
        const emails = el('id-emails').value.split(',').map((s) => s.trim()).filter(Boolean);
        try {
          await api('/api/identity/profile', {
            method: 'POST',
            body: JSON.stringify({
              full_name: el('id-full-name').value.trim(),
              phone_numbers: phones,
              email_addresses: emails,
              street_address: el('id-street').value.trim(),
              city: el('id-city').value.trim(),
              state_region: el('id-state').value.trim(),
              postal_code: el('id-postal').value.trim(),
            }),
          });
          // Clear write-only PII inputs immediately from DOM memory
          ['id-full-name', 'id-phones', 'id-emails', 'id-street', 'id-city', 'id-state', 'id-postal'].forEach((k) => {
            if (el(k)) el(k).value = '';
          });
          el('identity-profile-modal').close();
          setToast('Encrypted Identity Profile saved & registered in RedactionFirewall.');
          await refreshAll();
        } catch (err) {
          setToast('Identity profile error: ' + err.message, true);
        }
      });
    }

    const spamBtn = el('identity-spam-btn');
    if (spamBtn) spamBtn.addEventListener('click', () => el('spam-modal').showModal());
    const spamClose = el('spam-modal-close');
    if (spamClose) spamClose.addEventListener('click', () => el('spam-modal').close());
    const spamCancel = el('spam-modal-cancel');
    if (spamCancel) spamCancel.addEventListener('click', () => el('spam-modal').close());
    const spamForm = el('spam-form');
    if (spamForm) {
      spamForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const checked = Array.from(document.querySelectorAll('.spam-pii-check:checked')).map((c) => c.value);
        try {
          const res = await api('/api/identity/spam', {
            method: 'POST',
            body: JSON.stringify({
              channel: el('spam-channel').value,
              caller_known_pii: checked.length ? checked : ['full_name', 'phone_number'],
              impersonated_org: el('spam-org').value.trim(),
              caller_last4: el('spam-last4').value.trim(),
            }),
          });
          el('spam-org').value = '';
          el('spam-last4').value = '';
          el('spam-modal').close();
          setToast(`Spam incident logged. Identity Score: ${res.identity_score}/100.`);
          await refreshAll();
        } catch (err) {
          setToast('Spam log error: ' + err.message, true);
        }
      });
    }

    const defList = el('identity-defenses-list');
    if (defList) {
      defList.addEventListener('change', async (ev) => {
        const box = ev.target.closest('input[data-defense-key]');
        if (!box) return;
        const key = box.getAttribute('data-defense-key');
        try {
          const res = await api('/api/identity/defenses', {
            method: 'PATCH',
            body: JSON.stringify({ updates: { [key]: box.checked } }),
          });
          setToast(`Updated defense '${key}'. Identity Score: ${res.identity_score}/100.`);
          await refreshAll();
        } catch (err) {
          setToast('Defense update error: ' + err.message, true);
        }
      });
    }

    const brokerRows = el('identity-broker-rows');
    if (brokerRows) {
      brokerRows.addEventListener('change', async (ev) => {
        const sel = ev.target.closest('select[data-broker-status]');
        if (!sel) return;
        const brokerId = sel.getAttribute('data-broker-status');
        try {
          const res = await api(`/api/identity/brokers/${encodeURIComponent(brokerId)}`, {
            method: 'PATCH',
            body: JSON.stringify({ status: sel.value }),
          });
          setToast(`Updated ${brokerId} -> ${sel.value}. Identity Score: ${res.identity_score}/100.`);
          await refreshAll();
        } catch (err) {
          setToast('Broker update error: ' + err.message, true);
        }
      });
      brokerRows.addEventListener('click', (ev) => {
        const copyBtn = ev.target.closest('button[data-id-copy]');
        if (!copyBtn) return;
        copyIdentityFieldLocal(
          copyBtn.getAttribute('data-id-copy'),
          copyBtn.getAttribute('data-broker-id')
        );
      });
    }

    const viewTabs = el('view-tabs');
    if (viewTabs) {
      viewTabs.addEventListener('click', (ev) => {
        const btn = ev.target.closest('button[data-view]');
        if (!btn) return;
        applyView(btn.getAttribute('data-view') || 'all');
      });
    }

    const briefingList = el('briefing-actions-list');
    if (briefingList) {
      briefingList.addEventListener('click', (ev) => {
        const rotBtn = ev.target.closest('button[data-briefing-rotate]');
        if (rotBtn) {
          const h = rotBtn.getAttribute('data-briefing-rotate');
          if (h) rotateCred(h, false);
          return;
        }
        const astBtn = ev.target.closest('button[data-briefing-assisted]');
        if (astBtn) {
          const h = astBtn.getAttribute('data-briefing-assisted');
          if (h) startAssistedRotation(h);
          return;
        }
        const copyBtn = ev.target.closest('button[data-id-copy]');
        if (copyBtn) {
          copyIdentityFieldLocal(
            copyBtn.getAttribute('data-id-copy'),
            copyBtn.getAttribute('data-broker-id')
          );
        }
      });
    }

    const idClipBar = el('identity-clipboard-bar');
    if (idClipBar) {
      idClipBar.addEventListener('click', (ev) => {
        const btn = ev.target.closest('button[data-id-copy]');
        if (!btn) return;
        copyIdentityFieldLocal(btn.getAttribute('data-id-copy'), null);
      });
    }

    const astCopyNew = el('assisted-copy-new');
    if (astCopyNew) astCopyNew.addEventListener('click', () => assistedCopySlot('pending_password', false));
    const astCopyOld = el('assisted-copy-old');
    if (astCopyOld) astCopyOld.addEventListener('click', () => assistedCopySlot('current_password', false));
    const astCopyUser = el('assisted-copy-user');
    if (astCopyUser) astCopyUser.addEventListener('click', () => assistedCopySlot('username', false));
    const astRegen = el('assisted-regen-btn');
    if (astRegen) astRegen.addEventListener('click', () => assistedCopySlot('pending_password', true));
    const astCommit = el('assisted-commit-btn');
    if (astCommit) astCommit.addEventListener('click', () => finishAssistedRotation(true));
    const astAbort = el('assisted-abort-btn');
    if (astAbort) astAbort.addEventListener('click', () => finishAssistedRotation(false));
    const astClose = el('assisted-modal-close');
    if (astClose) astClose.addEventListener('click', () => finishAssistedRotation(false));

    document.addEventListener('keydown', (ev) => {
      const target = ev.target;
      const tag = target && target.tagName ? target.tagName.toUpperCase() : '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (target && target.isContentEditable)) {
        return;
      }
      if (document.querySelector('dialog[open]')) {
        return;
      }
      if (ev.key === '/' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        ev.preventDefault();
        if (state.activeView !== 'all' && state.activeView !== 'credentials') {
          applyView('credentials');
        }
        const searchEl = el('cred-search');
        if (searchEl) searchEl.focus();
      } else if (ev.key === 'r' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        ev.preventDefault();
        refreshAll()
          .then(() => setToast('Refreshed security posture.'))
          .catch((err) => setToast('Refresh error: ' + err.message, true));
      }
    });

    window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        refreshAll().catch(() => {});
      }
    }, 15000);
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireEvents();
    refreshAll().catch((err) => setToast('Dashboard error: ' + err.message, true));
  });
})();
