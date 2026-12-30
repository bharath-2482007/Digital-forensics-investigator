/**
 * CyberTrace - Bespoke Zero-Dependency SVG Data Visualizations
 */
(function (global) {
  'use strict';

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /**
   * Interactive Attack Graph (reacts live to Evidence Verification & Ablation!)
   */
  function renderAttackGraph(graph, evaluatedClaims, selectedEdgeId) {
    if (!graph || !graph.nodes || !graph.nodes.length) {
      return '<div class="empty-chart muted small" style="text-align:center; padding:42px 16px;">No logs loaded yet. Upload or paste logs in Log Reader to see the map.</div>';
    }
    const claimMap = new Map(evaluatedClaims.map((c) => [c.id, c]));
    const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));

    const colorForVerdict = (verdict, sev) => {
      if (verdict === 'COLLAPSED') return '#64748b';
      if (verdict === 'WEAKENED') return '#fbbf24';
      return sev === 'CRITICAL' ? '#fb7185' : '#38bdf8';
    };

    const edgesSvg = graph.edges.map((edge) => {
      const a = nodeMap.get(edge.from);
      const b = nodeMap.get(edge.to);
      if (!a || !b) return '';
      const clm = claimMap.get(edge.claimId);
      const verdict = clm ? clm.verdict : 'PROVEN';
      const conf = clm ? clm.confidence : 100;
      const stroke = colorForVerdict(verdict, edge.severity);
      const isSelected = selectedEdgeId === edge.id;
      const dash = verdict === 'COLLAPSED' ? '6 6' : verdict === 'WEAKENED' ? '10 5' : '';
      const opacity = verdict === 'COLLAPSED' ? 0.35 : isSelected ? 1 : 0.85;

      let d;
      let mx;
      let my;
      if (edge.curved) {
        const cx = (a.x + b.x) / 2;
        const cy = Math.min(a.y, b.y) + edge.curved;
        d = `M ${a.x} ${a.y - 26} Q ${cx} ${cy} ${b.x} ${b.y - 26}`;
        mx = cx;
        my = cy * 0.55 + (a.y - 26) * 0.45 - 6;
      } else {
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const len = Math.hypot(dx, dy) || 1;
        const sx = a.x + (dx / len) * 34;
        const sy = a.y + (dy / len) * 34;
        const ex = b.x - (dx / len) * 38;
        const ey = b.y - (dy / len) * 38;
        d = `M ${sx} ${sy} L ${ex} ${ey}`;
        mx = (sx + ex) / 2;
        my = (sy + ey) / 2 - 12;
      }

      const markerId = verdict === 'COLLAPSED' ? 'arr-gray' : verdict === 'WEAKENED' ? 'arr-amber' : edge.severity === 'CRITICAL' ? 'arr-red' : 'arr-cyan';

      return `
        <g class="graph-edge ${isSelected ? 'selected' : ''}" data-edge-id="${esc(edge.id)}" data-claim-id="${esc(edge.claimId)}" style="cursor:pointer;">
          <path d="${d}" fill="none" stroke="transparent" stroke-width="18"></path>
          <path d="${d}" fill="none" stroke="${stroke}" stroke-width="${isSelected ? 3.5 : 2.3}"
                stroke-dasharray="${dash}" stroke-opacity="${opacity}" marker-end="url(#${markerId})"
                class="${verdict === 'PROVEN' ? 'edge-pulse' : ''}"></path>
          ${verdict === 'PROVEN' ? `
            <circle r="3.4" fill="${stroke}" filter="url(#glow-sm)">
              <animateMotion dur="${edge.severity === 'CRITICAL' ? '2.4s' : '3.2s'}" repeatCount="indefinite" path="${d}" />
            </circle>
          ` : ''}
          <g transform="translate(${mx}, ${my})">
            <rect x="-78" y="-12" width="156" height="22" rx="7" fill="rgba(7,13,30,0.94)" stroke="${stroke}" stroke-opacity="${isSelected ? 1 : 0.5}" stroke-width="1"></rect>
            <text x="0" y="3" text-anchor="middle" fill="#f1f5f9" font-size="10" font-weight="600" font-family="Inter, sans-serif">
              ${esc(edge.mitre)} · ${conf}%
            </text>
          </g>
        </g>
      `;
    }).join('');

    const nodeColors = {
      attacker: { ring: '#fb7185', fill: '#230d19', badge: 'BAD IP' },
      compromised: { ring: '#fbbf24', fill: '#21190b', badge: 'HIT' },
      critical: { ring: '#38bdf8', fill: '#081b2e', badge: 'SERVER' },
      exfil: { ring: '#818cf8', fill: '#171534', badge: 'OUT' }
    };

    const nodesSvg = graph.nodes.map((n) => {
      const style = nodeColors[n.type] || nodeColors.compromised;
      return `
        <g class="graph-node" transform="translate(${n.x}, ${n.y})" data-node-id="${esc(n.id)}" style="cursor:pointer;">
          <circle r="34" fill="${style.ring}" fill-opacity="0.08" class="node-halo"></circle>
          <circle r="27" fill="${style.fill}" stroke="${style.ring}" stroke-width="2"></circle>
          <text x="0" y="-2" text-anchor="middle" fill="${style.ring}" font-size="8.5" font-weight="700" letter-spacing="0.08em" font-family="JetBrains Mono, ui-monospace, monospace">${esc(style.badge)}</text>
          <text x="0" y="10" text-anchor="middle" fill="#f8fafc" font-size="8" font-family="Inter, sans-serif">${esc(n.label.length > 10 ? n.label.slice(0, 9) + '…' : n.label)}</text>
          <text x="0" y="46" text-anchor="middle" fill="#f1f5f9" font-size="11" font-weight="600" font-family="Inter, sans-serif">${esc(n.label)}</text>
          <text x="0" y="60" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="JetBrains Mono, ui-monospace, monospace">${esc(n.sub)}</text>
        </g>
      `;
    }).join('');

    return `
      <svg viewBox="0 0 970 375" class="attack-graph-svg" role="img" aria-label="Simple Attack Path Map">
        <defs>
          <filter id="glow-sm" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
          <pattern id="soc-grid" width="28" height="28" patternUnits="userSpaceOnUse">
            <path d="M 28 0 L 0 0 0 28" fill="none" stroke="rgba(148,163,184,0.06)" stroke-width="1"/>
          </pattern>
          <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
          </marker>
          <marker id="arr-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#06b6d4" />
          </marker>
          <marker id="arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
          </marker>
          <marker id="arr-gray" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
          </marker>
        </defs>
        <rect x="0" y="0" width="970" height="375" rx="12" fill="url(#soc-grid)"></rect>
        ${edgesSvg}
        ${nodesSvg}
      </svg>
    `;
  }

  /**
   * Event Volume & Threat Timeline Histogram with Gap Overlays
   */
  function renderTimelineChart(events, flaggedIds, gaps, mode = 'normalized') {
    if (!events.length) return '<div class="empty-chart muted small" style="text-align:center; padding:42px 16px;">No parsed events yet. Upload or paste logs in Engine 1 to plot the timeline.</div>';
    const timeOf = (e) => (mode === 'raw' ? e.rawEpochMs : e.normalizedMs);
    const valid = events.filter((e) => Number.isFinite(timeOf(e)));
    const minT = Math.min(...valid.map(timeOf));
    const maxT = Math.max(...valid.map(timeOf));
    const span = Math.max(60000, maxT - minT);

    const bins = 42;
    const normalBins = new Array(bins).fill(0);
    const threatBins = new Array(bins).fill(0);

    for (const e of valid) {
      const b = Math.min(bins - 1, Math.max(0, Math.floor(((timeOf(e) - minT) / span) * bins)));
      if (flaggedIds.has(e.id)) threatBins[b]++;
      else normalBins[b]++;
    }

    const maxCount = Math.max(1, ...normalBins.map((v, i) => v + threatBins[i]));
    const W = 900;
    const H = 220;
    const padL = 42;
    const padR = 16;
    const padT = 20;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const barW = plotW / bins - 3;

    const gapBands = (mode === 'normalized' ? gaps : []).map((g) => {
      const x1 = padL + Math.max(0, ((g.startMs - minT) / span) * plotW);
      const x2 = padL + Math.min(plotW, ((g.endMs - minT) / span) * plotW);
      const bw = Math.max(6, x2 - x1);
      const color = g.cause === 'Cleared by Attacker' ? '#f43f5e' : g.cause === 'Computer Offline' ? '#38bdf8' : '#f59e0b';
      return `
        <g>
          <rect x="${x1}" y="${padT}" width="${bw}" height="${plotH}" fill="${color}" fill-opacity="0.16" stroke="${color}" stroke-dasharray="3 3" stroke-width="1"></rect>
          <text x="${x1 + bw / 2}" y="${padT - 5}" text-anchor="middle" fill="${color}" font-size="8.5" font-family="JetBrains Mono, ui-monospace, monospace">${esc(g.id)}</text>
        </g>
      `;
    }).join('');

    const barsSvg = normalBins.map((n, i) => {
      const th = threatBins[i];
      const x = padL + i * (plotW / bins) + 1.5;
      const nH = (n / maxCount) * plotH;
      const tH = (th / maxCount) * plotH;
      const nY = padT + plotH - nH;
      const tY = nY - tH;
      return `
        <g>
          <rect x="${x}" y="${nY}" width="${Math.max(2, barW)}" height="${Math.max(0, nH)}" rx="2" fill="rgba(56, 189, 248, 0.34)"></rect>
          ${th > 0 ? `<rect x="${x}" y="${tY}" width="${Math.max(2, barW)}" height="${Math.max(4, tH)}" rx="2" fill="#f43f5e"></rect>` : ''}
        </g>
      `;
    }).join('');

    const xTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const t = new Date(minT + f * span);
      const lbl = t.toISOString().slice(11, 16);
      const x = padL + f * plotW;
      return `<text x="${x}" y="${H - 12}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="JetBrains Mono, ui-monospace, monospace">${lbl}</text>`;
    }).join('');

    const yTicks = [0, 0.5, 1].map((f) => {
      const y = padT + plotH * (1 - f);
      const val = Math.round(maxCount * f);
      return `
        <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(148,163,184,0.12)" stroke-width="1"></line>
        <text x="${padL - 8}" y="${y + 3}" text-anchor="end" fill="#64748b" font-size="9.5" font-family="JetBrains Mono, ui-monospace, monospace">${val}</text>
      `;
    }).join('');

    return `
      <svg viewBox="0 0 ${W} ${H}" class="timeline-svg" role="img" aria-label="Unified Timeline Volume Chart">
        ${yTicks}
        ${gapBands}
        ${barsSvg}
        ${xTicks}
      </svg>
    `;
  }

  /**
   * Before vs After Time Normalization Causal Ordering Strip
   */
  function renderParadoxDiagram(paradoxChecks) {
    if (!paradoxChecks.length) return '';
    return paradoxChecks.map((p) => {
      const rawStatus = p.rawOk ? 'OK' : 'INVERTED';
      const normStatus = p.normOk ? 'FIXED' : 'STILL SKEWED';
      return `
        <div class="paradox-card ${p.normOk ? 'fixed' : 'skewed'}">
          <div class="paradox-head">
            <span class="paradox-title">${esc(p.label)}</span>
            <div class="paradox-pills">
              <span class="pill ${p.rawOk ? 'pill-green' : 'pill-red'}">Before: ${p.rawOk ? 'Right' : 'Wrong Order'}</span>
              <span class="pill ${p.normOk ? 'pill-green' : 'pill-amber'}">After: ${p.normOk ? 'Fixed' : 'Still Off'}</span>
            </div>
          </div>
          <div class="paradox-grid">
            <div class="paradox-col">
              <span class="muted-label">BEFORE (Different Clocks)</span>
              <div class="pair-line">
                <code>${esc(p.aRaw)}</code> <span>${esc(p.aHost)} · ${esc(p.aLabel)}</span>
              </div>
              <div class="pair-arrow ${p.rawOk ? '' : 'bad'}">${p.rawOk ? '↓ happened first' : '⚠ showed up AFTER the next step!'}</div>
              <div class="pair-line">
                <code>${esc(p.bRaw)}</code> <span>${esc(p.bHost)} · ${esc(p.bLabel)}</span>
              </div>
            </div>
            <div class="paradox-col norm">
              <span class="muted-label">AFTER (Fixed Time)</span>
              <div class="pair-line">
                <code>${esc(p.aNorm)}</code> <span>${esc(p.aHost)} · ${esc(p.aLabel)}</span>
              </div>
              <div class="pair-arrow ok">${p.normOk ? '↓ right order restored' : '⚠ move the slider to match clocks'}</div>
              <div class="pair-line">
                <code>${esc(p.bNorm)}</code> <span>${esc(p.bHost)} · ${esc(p.bLabel)}</span>
              </div>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  /**
   * Sequence Continuity Strip (shows intact green log ranges vs missing red/amber gap slots)
   */
  function renderSequenceStrip(strip) {
    const total = Math.max(1, strip.maxSeq - strip.minSeq + 1);
    const segments = [];
    const sortedGaps = [...strip.gaps].sort((a, b) => a.startSeq - b.startSeq);
    let cursor = strip.minSeq;

    for (const g of sortedGaps) {
      if (g.startSeq > cursor) {
        const w = ((g.startSeq - cursor) / total) * 100;
        segments.push({ type: 'ok', w, title: `Intact #${cursor}–#${g.startSeq}` });
      }
      const gw = Math.max(2.6, ((g.endSeq - g.startSeq - 1) / total) * 100);
      segments.push({
        type: g.cause === 'Cleared by Attacker' ? 'cleared' : 'gap',
        w: gw,
        title: `${g.id}: Missing ${g.missingCount} (#${g.startSeq}→#${g.endSeq}) · ${g.cause}`
      });
      cursor = g.endSeq;
    }
    if (cursor < strip.maxSeq) {
      segments.push({ type: 'ok', w: ((strip.maxSeq - cursor) / total) * 100, title: `Intact #${cursor}–#${strip.maxSeq}` });
    }

    const totalW = segments.reduce((s, x) => s + x.w, 0) || 100;
    const barHtml = segments.map((seg) => {
      const pct = (seg.w / totalW) * 100;
      const cls = seg.type === 'cleared' ? 'seq-seg cleared' : seg.type === 'gap' ? 'seq-seg gap' : 'seq-seg ok';
      return `<div class="${cls}" style="width:${pct.toFixed(2)}%" title="${esc(seg.title)}"></div>`;
    }).join('');

    return `
      <div class="seq-strip-card">
        <div class="seq-strip-head">
          <div>
            <strong>${esc(strip.host)}</strong>
            <span class="muted mono"> · ${esc(strip.sourceFile)}</span>
          </div>
          <div class="mono small">
            #${strip.minSeq} → #${strip.maxSeq} &nbsp;|&nbsp;
            <span class="${strip.missingCount > 0 ? 'text-amber' : 'text-green'}">
              ${strip.missingCount > 0 ? `${strip.missingCount} missing` : '100% continuous'}
            </span>
          </div>
        </div>
        <div class="seq-bar">${barHtml}</div>
      </div>
    `;
  }

  /**
   * 5-Engine Architecture Live Pipeline Flow
   */
  function renderPipelineDiagram(stats) {
    const engines = [
      { id: 'ingest', num: 'STEP 1', name: 'Log Reader', desc: 'Reads CSV, TXT & JSON into one simple view', metric: `${stats.totalEvents.toLocaleString()} read`, color: '#38bdf8' },
      { id: 'time', num: 'STEP 2', name: 'Time Order', desc: 'Fixes wrong computer clocks', metric: `${stats.paradoxFixed} order fixes`, color: '#60a5fa' },
      { id: 'threats', num: 'STEP 3', name: 'Alerts & Map', desc: 'Finds danger hidden in normal logs', metric: `${stats.alertCount} warnings`, color: '#fb7185' },
      { id: 'gaps', num: 'STEP 4', name: 'Missing Logs', desc: 'Spots deleted or skipped entries', metric: `${stats.gapCount} gaps found`, color: '#fbbf24' },
      { id: 'proof', num: 'STEP 5', name: 'Proof Check', desc: 'Remove any clue & re-test', metric: `${stats.provenCount}/${stats.claimCount} proven`, color: '#34d399' }
    ];

    return `
      <div class="pipeline-track">
        ${engines.map((e, idx) => `
          <button class="pipeline-node" data-nav="${e.id}" style="--eng-color:${e.color}">
            <div class="eng-top">
              <span class="eng-num">ENGINE ${e.num}</span>
              <span class="eng-dot"></span>
            </div>
            <div class="eng-name">${esc(e.name)}</div>
            <div class="eng-desc">${esc(e.desc)}</div>
            <div class="eng-metric">${esc(e.metric)}</div>
          </button>
          ${idx < engines.length - 1 ? `<div class="pipeline-arrow"><span class="arrow-pulse"></span>➜</div>` : ''}
        `).join('')}
      </div>
    `;
  }

  /**
   * Smooth Glowing Spline Line + Area Chart ("Live Threat Activity")
   */
  function renderActivityLineChart(events, flaggedIds) {
    const W = 720;
    const H = 205;
    const padL = 38;
    const padR = 16;
    const padT = 18;
    const padB = 30;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const bins = 18;

    let series = new Array(bins).fill(0);
    let labels = ['T-18', 'T-12', 'T-6', 'T-3', 'NOW'];

    if (events.length) {
      const valid = events.filter((e) => Number.isFinite(e.normalizedMs));
      const minT = Math.min(...valid.map((e) => e.normalizedMs));
      const maxT = Math.max(...valid.map((e) => e.normalizedMs));
      const span = Math.max(60000, maxT - minT);

      for (const e of valid) {
        const b = Math.min(bins - 1, Math.max(0, Math.floor(((e.normalizedMs - minT) / span) * bins)));
        // Weight suspicious clues prominently so spikes visibly tell the attack story
        series[b] += flaggedIds.has(e.id) ? 14 : 1;
      }
      labels = [0, 0.25, 0.5, 0.75, 1].map((f) => new Date(minT + f * span).toISOString().slice(11, 16));
    } else {
      // Calm standby preview wave when no logs are parsed yet
      series = [2, 3, 2, 4, 3, 2, 3, 2, 2, 3, 2, 4, 3, 2, 2, 3, 2, 2];
    }

    const maxV = Math.max(10, ...series) * 1.15;
    const pts = series.map((v, i) => ({
      x: padL + (i / (bins - 1)) * plotW,
      y: padT + plotH - (v / maxV) * plotH,
      v
    }));

    // Build smooth Catmull-Rom / quadratic spline
    let lineD = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const prev = pts[i - 1];
      const cur = pts[i];
      const cx = (prev.x + cur.x) / 2;
      lineD += ` C ${cx.toFixed(1)} ${prev.y.toFixed(1)}, ${cx.toFixed(1)} ${cur.y.toFixed(1)}, ${cur.x.toFixed(1)} ${cur.y.toFixed(1)}`;
    }
    const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

    const gridY = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const y = padT + plotH * (1 - f);
      const val = Math.round(maxV * f);
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.1)" stroke-width="1"></line>
        <text x="${padL - 8}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="#64748b" font-size="9.5" font-family="JetBrains Mono, ui-monospace, monospace">${events.length ? val : 0}</text>
      `;
    }).join('');

    const xTicks = labels.map((lbl, i) => {
      const x = padL + (i / (labels.length - 1)) * plotW;
      return `<text x="${x.toFixed(1)}" y="${H - 9}" text-anchor="middle" fill="#64748b" font-size="10" font-family="JetBrains Mono, ui-monospace, monospace">${esc(lbl)}</text>`;
    }).join('');

    const dots = pts.map((p) => {
      const isPeak = events.length && p.v >= maxV * 0.55;
      const r = isPeak ? 4.2 : 2.8;
      const fill = isPeak ? '#e0f2fe' : '#bae6fd';
      const stroke = isPeak ? '#38bdf8' : 'none';
      return `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" fill="${fill}" stroke="${stroke}" stroke-width="1.6" opacity="${events.length ? 0.95 : 0.45}"></circle>`;
    }).join('');

    return `
      <svg viewBox="0 0 ${W} ${H}" class="activity-svg" role="img" aria-label="Live Threat Activity Line Chart">
        <defs>
          <linearGradient id="actAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#3b82f6" stop-opacity="${events.length ? '0.42' : '0.18'}" />
            <stop offset="65%" stop-color="#2563eb" stop-opacity="${events.length ? '0.14' : '0.06'}" />
            <stop offset="100%" stop-color="#2563eb" stop-opacity="0" />
          </linearGradient>
          <filter id="actGlow" x="-10%" y="-20%" width="120%" height="140%">
            <feGaussianBlur stdDeviation="2.6" result="blur" />
            <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>
        ${gridY}
        <path d="${areaD}" fill="url(#actAreaGrad)"></path>
        <path d="${lineD}" fill="none" stroke="#38bdf8" stroke-width="2.6" filter="url(#actGlow)" stroke-opacity="${events.length ? '1' : '0.55'}"></path>
        ${dots}
        ${xTicks}
      </svg>
    `;
  }

  /**
   * Multi-color Gradient Donut Ring Chart ("Incident Overview")
   */
  function renderDonutChart(alerts, totalEvents) {
    const highCount = alerts.filter((a) => a.severity === 'CRITICAL' || a.severity === 'HIGH').length;
    const medCount = alerts.filter((a) => a.severity === 'MEDIUM').length;
    const lowCount = Math.max(0, totalEvents - highCount - medCount);
    const total = Math.max(1, highCount + medCount + lowCount);
    const hasData = totalEvents > 0;

    const pHigh = hasData ? Math.round((highCount / total) * 100) : 0;
    const pMed = hasData ? Math.round((medCount / total) * 100) : 0;
    const pLow = hasData ? Math.max(0, 100 - pHigh - pMed) : 100;

    const R = 52;
    const C = 2 * Math.PI * R;
    const segHigh = (pHigh / 100) * C;
    const segMed = (pMed / 100) * C;
    const segLow = (pLow / 100) * C;

    return `
      <div class="donut-wrap">
        <svg width="146" height="146" viewBox="0 0 146 146" aria-label="Risk Breakdown Donut">
          <defs>
            <linearGradient id="ringBluePurple" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#38bdf8"/>
              <stop offset="55%" stop-color="#3b82f6"/>
              <stop offset="100%" stop-color="#a855f7"/>
            </linearGradient>
            <linearGradient id="ringRedAmber" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#fb7185"/>
              <stop offset="100%" stop-color="#fb923c"/>
            </linearGradient>
          </defs>
          <circle cx="73" cy="73" r="${R}" fill="none" stroke="rgba(148,185,255,0.12)" stroke-width="14"></circle>
          <circle cx="73" cy="73" r="${R}" fill="none" stroke="url(#ringBluePurple)" stroke-width="14" stroke-linecap="round"
            stroke-dasharray="${segLow.toFixed(1)} ${C.toFixed(1)}" stroke-dashoffset="0"
            transform="rotate(-90 73 73)" stroke-opacity="${hasData ? 0.92 : 0.35}"></circle>
          ${pMed > 0 ? `<circle cx="73" cy="73" r="${R}" fill="none" stroke="#f59e0b" stroke-width="14"
            stroke-dasharray="${segMed.toFixed(1)} ${C.toFixed(1)}" stroke-dashoffset="${(-segLow).toFixed(1)}"
            transform="rotate(-90 73 73)"></circle>` : ''}
          ${pHigh > 0 ? `<circle cx="73" cy="73" r="${R}" fill="none" stroke="url(#ringRedAmber)" stroke-width="14"
            stroke-dasharray="${segHigh.toFixed(1)} ${C.toFixed(1)}" stroke-dashoffset="${(-(segLow + segMed)).toFixed(1)}"
            transform="rotate(-90 73 73)"></circle>` : ''}
          <text x="73" y="70" text-anchor="middle" fill="#fff" font-size="22" font-weight="800" font-family="Inter, sans-serif">${hasData ? totalEvents.toLocaleString() : '0'}</text>
          <text x="73" y="88" text-anchor="middle" fill="#93a8c7" font-size="10.5" font-family="Inter, sans-serif">Total Logs</text>
        </svg>
        <div class="donut-legend">
          <div class="donut-row"><span><span class="donut-dot" style="background:#fb7185;"></span>High Risk</span><strong class="mono">${pHigh}%</strong></div>
          <div class="donut-row"><span><span class="donut-dot" style="background:#f59e0b;"></span>Medium Risk</span><strong class="mono">${pMed}%</strong></div>
          <div class="donut-row"><span><span class="donut-dot" style="background:#38bdf8;"></span>Safe / Low</span><strong class="mono">${pLow}%</strong></div>
        </div>
      </div>
    `;
  }

  /**
   * Sleek Welcome Banner Artwork (Glowing Fingerprint + Mini Laptop)
   */
  function renderWelcomeArt() {
    return `
      <svg width="265" height="92" viewBox="0 0 265 92" fill="none" aria-hidden="true">
        <defs>
          <radialGradient id="fpGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.32"/>
            <stop offset="100%" stop-color="#38bdf8" stop-opacity="0"/>
          </radialGradient>
          <linearGradient id="lapScreen" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="#1e40af"/>
            <stop offset="100%" stop-color="#0ea5e9" stop-opacity="0.4"/>
          </linearGradient>
        </defs>
        <!-- Soft fingerprint rings -->
        <circle cx="66" cy="46" r="46" fill="url(#fpGlow)"/>
        <g stroke="#60a5fa" stroke-opacity="0.42" stroke-width="1.4" stroke-linecap="round">
          <path d="M44 52c0-13 9.8-23 22-23s22 10 22 23"/>
          <path d="M50 54c0-9.6 7.2-17 16-17s16 7.4 16 17v8"/>
          <path d="M56 54c0-6.2 4.5-11 10-11s10 4.8 10 11v12"/>
          <path d="M62 55c0-2.8 1.8-5 4-5s4 2.2 4 5v14"/>
          <line x1="66" y1="53" x2="66" y2="69"/>
          <path d="M48 64c2 6 8 11 16 12"/>
        </g>
        <!-- Mini floating panels -->
        <rect x="122" y="18" width="44" height="30" rx="5" fill="rgba(30,58,138,0.45)" stroke="#60a5fa" stroke-opacity="0.5"/>
        <line x1="129" y1="28" x2="156" y2="28" stroke="#7dd3fc" stroke-width="1.6" stroke-linecap="round"/>
        <line x1="129" y1="35" x2="148" y2="35" stroke="#818cf8" stroke-width="1.6" stroke-linecap="round"/>
        <line x1="129" y1="41" x2="154" y2="41" stroke="#38bdf8" stroke-width="1.4" stroke-linecap="round"/>
        <!-- Sleek laptop -->
        <rect x="176" y="14" width="68" height="46" rx="6" fill="url(#lapScreen)" stroke="#7dd3fc" stroke-width="1.5"/>
        <path d="M186 44l10-9 9 6 12-13 9 8 8-7" stroke="#e0f2fe" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        <path d="M164 60h92l-8 14h-76l-8-14z" fill="rgba(30,64,175,0.6)" stroke="#60a5fa" stroke-width="1.2"/>
        <ellipse cx="210" cy="76" rx="48" ry="6" fill="#3b82f6" fill-opacity="0.28"/>
      </svg>
    `;
  }

  /**
   * Minimal KPI Sparkline Curve
   */
  function renderSparkline(values, color = '#38bdf8') {
    const W = 72;
    const H = 28;
    const max = Math.max(1, ...values);
    const min = Math.min(0, ...values);
    const span = Math.max(1, max - min);
    const pts = values.map((v, i) => `${((i / (values.length - 1)) * W).toFixed(1)},${(H - 3 - ((v - min) / span) * (H - 6)).toFixed(1)}`).join(' ');
    return `
      <svg viewBox="0 0 ${W} ${H}" class="hud-kpi-spark" aria-hidden="true">
        <polyline fill="none" stroke="${color}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" points="${pts}" opacity="0.9"></polyline>
      </svg>
    `;
  }

  global.CyberTraceCharts = {
    renderAttackGraph,
    renderTimelineChart,
    renderParadoxDiagram,
    renderSequenceStrip,
    renderPipelineDiagram,
    renderActivityLineChart,
    renderDonutChart,
    renderSparkline,
    renderWelcomeArt
  };
})(window);
