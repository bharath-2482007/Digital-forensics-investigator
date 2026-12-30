/**
 * CyberTrace - Five Forensic Processing Engines (Pure Browser JS)
 *
 *  Engine 1: Universal Log Parser        (CSV, TXT/Syslog, JSON -> Unified Schema)
 *  Engine 2: Time Normalization Engine   (Fixes clock skew & computes causal inversions)
 *  Engine 3: Threat Detection Engine     (Sigma-style rules -> MITRE ATT&CK Alerts & Graph)
 *  Engine 4: Log Gap Detection Engine    (Sequence breaks, offline windows, clearing signs)
 *  Engine 5: Evidence Verification       (Claim-to-log linking + Counterfactual Ablation Lab)
 */
(function (global) {
  'use strict';

  function fastHash(str) {
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
  }

  function parseCsvLine(line) {
    const out = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQuotes) {
        if (ch === '"' && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          cur += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === ',') {
          out.push(cur);
          cur = '';
        } else {
          cur += ch;
        }
      }
    }
    out.push(cur);
    return out;
  }

  function pickField(obj, aliases, fallback = '') {
    for (const key of aliases) {
      if (obj[key] !== undefined && obj[key] !== null && obj[key] !== '') return obj[key];
    }
    const lowerMap = {};
    for (const k of Object.keys(obj)) lowerMap[k.toLowerCase()] = obj[k];
    for (const key of aliases) {
      const v = lowerMap[key.toLowerCase()];
      if (v !== undefined && v !== null && v !== '') return v;
    }
    return fallback;
  }

  function parseTimestampToMs(raw) {
    if (raw == null || raw === '') return NaN;
    if (typeof raw === 'number') {
      return raw > 1e12 ? raw : raw * 1000;
    }
    const s = String(raw).trim();
    if (/^\d{10,13}$/.test(s)) {
      const n = Number(s);
      return n > 1e12 ? n : n * 1000;
    }
    // Apache/Nginx CLF: 14/Nov/2026:08:12:04 +0000
    const clfMatch = s.match(/^(\d{1,2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?/);
    if (clfMatch) {
      const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
      const [, dd, mon, yyyy, hh, mi, ss, tz] = clfMatch;
      const isoTz = tz ? `${tz.slice(0, 3)}:${tz.slice(3)}` : 'Z';
      return Date.parse(`${yyyy}-${String((months[mon] ?? 0) + 1).padStart(2, '0')}-${String(dd).padStart(2, '0')}T${hh}:${mi}:${ss}${isoTz}`);
    }
    // US local MM/DD/YYYY HH:mm:ss (treated as UTC before host skew)
    const usMatch = s.match(/^(\d{2})\/(\d{2})\/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})/);
    if (usMatch) {
      const [, mm, dd, yyyy, hh, mi, ss] = usMatch;
      return Date.UTC(+yyyy, +mm - 1, +dd, +hh, +mi, +ss);
    }
    // YYYY-MM-DD HH:mm:ss (no tz -> assume UTC)
    const ymdMatch = s.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})/);
    if (ymdMatch) {
      const [, yyyy, mm, dd, hh, mi, ss] = ymdMatch;
      return Date.UTC(+yyyy, +mm - 1, +dd, +hh, +mi, +ss);
    }
    // RFC 3164 Syslog: "Nov 14 08:12:04"
    const sysMatch = s.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/);
    if (sysMatch) {
      const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
      const [, mon, dd, hh, mi, ss] = sysMatch;
      return Date.UTC(2026, months[mon] ?? 10, +dd, +hh, +mi, +ss);
    }
    const d = Date.parse(s);
    return Number.isFinite(d) ? d : NaN;
  }

  // =========================================================================
  // ENGINE 1: Universal Log Parser (supports ANY CSV, JSON, TXT/Syslog/CLF/KV)
  // =========================================================================
  const UniversalLogParser = {
    detectFormat(filename, content) {
      const ext = (filename.split('.').pop() || '').toLowerCase();
      const trimmed = String(content || '').trim();
      if (ext === 'json' || ext === 'jsonl' || ext === 'ndjson') return 'JSON';
      if (ext === 'csv') return 'CSV';
      if (trimmed.startsWith('[') || trimmed.startsWith('{')) return 'JSON';
      const firstLine = trimmed.split(/\r?\n/)[0] || '';
      if (firstLine.includes(',') && !/^[A-Z][a-z]{2}\s+\d{1,2}/.test(firstLine) && firstLine.split(',').length >= 3) {
        return 'CSV';
      }
      return 'TXT';
    },

    parseFile(fileObj, startIndex = 1) {
      const content = String(fileObj.content || '');
      const format = (fileObj.format && fileObj.format !== 'AUTO')
        ? fileObj.format
        : this.detectFormat(fileObj.name, content);
      const events = [];
      let idx = startIndex;

      if (format === 'JSON') {
        let parsed = [];
        try {
          const json = JSON.parse(content);
          parsed = Array.isArray(json) ? json : (json.events || json.records || json.logs || json.data || [json]);
        } catch (err) {
          // Try JSON Lines (NDJSON) fallback!
          const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
          try {
            parsed = lines.map((l) => JSON.parse(l));
          } catch (err2) {
            return { format, events: [], error: 'Invalid JSON/NDJSON syntax: ' + err.message };
          }
        }
        for (const row of parsed) {
          if (!row || typeof row !== 'object') continue;
          const rawTs = pickField(row, ['TimeCreated', 'timestamp', 'time', 'ts', 'date', 'datetime', '@timestamp', 'created_at', 'eventTime', 'epoch_ms', 'epoch'], '');
          const host = String(pickField(row, ['Computer', 'host', 'hostname', 'device', 'node', 'source', 'server', 'machine'], fileObj.name.replace(/\.[^.]+$/, '') || 'HOST-01'));
          const rawStr = JSON.stringify(row);
          const evId = pickField(row, ['EventID', 'event_id', 'eventId', 'code', 'id'], '');
          const evIdNum = /^\d+$/.test(String(evId)) ? Number(evId) : null;
          const seqVal = pickField(row, ['RecordID', 'record_id', 'seq_id', 'seq', 'sequence', 'SeqID'], null);
          const bytesVal = Number(pickField(row, ['bytes', 'size', 'bytes_sent', 'tx_bytes', 'length'], 0)) || 0;
          const portVal = pickField(row, ['dst_port', 'dest_port', 'port', 'dpt', 'remote_port'], null);
          const actionRaw = String(pickField(row, ['action', 'status', 'outcome', 'result', 'decision', 'level', 'severity'], ''));
          const message = String(pickField(row, ['Message', 'message', 'msg', 'command_line', 'cmdline', 'description', 'details', 'event'], rawStr.slice(0, 180)));
          const parsedMs = parseTimestampToMs(rawTs);
          events.push({
            id: `EVD-${String(idx++).padStart(4, '0')}`,
            seqId: seqVal !== null && Number.isFinite(Number(seqVal)) ? Number(seqVal) : null,
            sourceFile: fileObj.name,
            format: 'JSON',
            host,
            category: String(pickField(row, ['Channel', 'category', 'type', 'event_type'], evIdNum ? (evIdNum === 1102 || evIdNum === 4688 || evIdNum === 7045 ? 'Security/Audit' : 'Auth') : 'System')),
            eventType: evIdNum ? `EventID:${evIdNum}` : String(pickField(row, ['event_type', 'type', 'action'], 'json_event')),
            eventIdCode: evIdNum,
            user: String(pickField(row, ['AccountName', 'user', 'username', 'account', 'usr', 'actor'], '—')),
            srcIp: String(pickField(row, ['IpAddress', 'src_ip', 'source_ip', 'client_ip', 'ip', 'remote_ip', 'src'], '—')),
            dstIp: String(pickField(row, ['dst_ip', 'dest_ip', 'target_ip', 'destination_ip', 'dst'], host === 'DC-01' ? '10.10.1.5' : '—')),
            dstPort: portVal !== null && Number.isFinite(Number(portVal)) ? Number(portVal) : null,
            bytes: bytesVal,
            action: actionRaw || (evIdNum === 4625 || /fail|deny|block|error|unauth/i.test(message) ? 'FAIL' : evIdNum === 1102 ? 'CLEAR' : 'INFO'),
            process: String(pickField(row, ['ProcessName', 'process', 'process_name', 'service', 'app', 'program', 'exe'], '—')),
            message,
            rawTimestamp: String(rawTs || '—'),
            rawEpochMs: Number.isFinite(parsedMs) ? parsedMs : Date.now() + idx * 1000,
            hasRealTimestamp: Number.isFinite(parsedMs),
            rawLine: rawStr,
            hash: fastHash(rawStr),
            tag: String(pickField(row, ['Tag', 'tag', 'note', 'label'], ''))
          });
        }
      } else if (format === 'CSV') {
        const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
        if (lines.length < 2) return { format, events: [], error: 'CSV requires a header row and at least one data row.' };
        const headers = parseCsvLine(lines[0]).map((h) => h.trim());
        const lowerHeaders = headers.map((h) => h.toLowerCase());
        const isFirewall = lowerHeaders.some((h) => ['src_ip', 'source_ip', 'src'].includes(h)) && lowerHeaders.some((h) => ['dst_ip', 'dest_ip', 'dst'].includes(h));
        const isProcess = lowerHeaders.some((h) => ['command_line', 'cmdline', 'process_name', 'process'].includes(h));

        for (let r = 1; r < lines.length; r++) {
          const vals = parseCsvLine(lines[r]);
          const obj = {};
          headers.forEach((h, i) => { obj[h] = vals[i] ?? ''; });

          const rawTs = pickField(obj, ['epoch_ms', 'epoch', 'timestamp', 'time', 'ts', 'date', 'datetime', 'TimeCreated', 'created_at'], '');
          const host = String(pickField(obj, ['host', 'hostname', 'computer', 'device', 'node', 'server'], isFirewall ? 'FW-EDGE01' : fileObj.name.replace(/\.[^.]+$/, '') || 'HOST-01'));
          const srcIp = String(pickField(obj, ['src_ip', 'source_ip', 'client_ip', 'ip', 'src'], host === 'WS-014' ? '10.10.14.28' : host === 'FILE-SRV01' ? '10.10.1.22' : '—'));
          const dstIp = String(pickField(obj, ['dst_ip', 'dest_ip', 'target_ip', 'dst'], '—'));
          const dstPort = pickField(obj, ['dst_port', 'dest_port', 'port', 'dpt'], null);
          const bytesVal = Number(pickField(obj, ['bytes', 'size', 'length', 'tx_bytes'], 0)) || 0;
          const action = String(pickField(obj, ['action', 'status', 'outcome', 'result', 'level'], 'ALLOW'));
          const proto = String(pickField(obj, ['proto', 'protocol'], 'TCP'));
          const note = String(pickField(obj, ['note', 'tag', 'label', 'reason'], ''));
          const customMsg = String(pickField(obj, ['command_line', 'cmdline', 'message', 'msg', 'description', 'details'], ''));
          const msg = customMsg || (isFirewall
            ? `${proto} ${srcIp} → ${dstIp}${dstPort ? ':' + dstPort : ''} [${action}] (${bytesVal.toLocaleString()} B) ${note}`.trim()
            : lines[r]);
          const seqVal = pickField(obj, ['seq_id', 'seq', 'record_id', 'RecordID', 'sequence'], null);
          const evIdVal = pickField(obj, ['event_id', 'EventID', 'eventid', 'code'], null);
          const parsedMs = parseTimestampToMs(rawTs);

          events.push({
            id: `EVD-${String(idx++).padStart(4, '0')}`,
            seqId: seqVal !== null && Number.isFinite(Number(seqVal)) ? Number(seqVal) : null,
            sourceFile: fileObj.name,
            format: 'CSV',
            host,
            category: isFirewall ? 'Network' : (isProcess ? 'Process' : String(pickField(obj, ['category', 'type'], 'General'))),
            eventType: isFirewall ? 'net_flow' : (isProcess ? 'proc_create' : 'csv_event'),
            eventIdCode: evIdVal !== null && /^\d+$/.test(String(evIdVal)) ? Number(evIdVal) : null,
            user: String(pickField(obj, ['user', 'username', 'account', 'AccountName'], '—')),
            srcIp,
            dstIp,
            dstPort: dstPort !== null && Number.isFinite(Number(dstPort)) ? Number(dstPort) : null,
            bytes: bytesVal,
            action,
            process: String(pickField(obj, ['process_name', 'process', 'service', 'app', 'program'], isFirewall ? 'netfilter' : '—')),
            message: msg,
            rawTimestamp: String(rawTs || '—'),
            rawEpochMs: Number.isFinite(parsedMs) ? parsedMs : Date.now() + idx * 1000,
            hasRealTimestamp: Number.isFinite(parsedMs),
            rawLine: lines[r],
            hash: fastHash(lines[r]),
            tag: note
          });
        }
      } else {
        // TXT / RFC 3164 Syslog / Apache CLF / Key=Value / Generic Text
        const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
        for (const line of lines) {
          const m = line.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s[:]+)(?:\[(\d+)\])?:\s*(?:\[seq=(\d+)\]\s*)?(.*)$/);
          const clf = !m && line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})\s+(\d+|-)/);
          if (m) {
            const [, ts, host, svc, , seqStr, msg] = m;
            const ipMatch = msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
            const userMatch = msg.match(/(?:for (?:invalid user )?|USER=|user=)(\S+)/);
            const action = /Failed password|invalid user|denied|error|unauthorized/i.test(msg) ? 'FAIL'
              : /Accepted/i.test(msg) ? 'ALLOW'
              : /curl|wget|shadow|Shutting down|cleared|wevtutil|rm -rf/i.test(msg) ? 'ALERT'
              : 'INFO';
            const parsedMs = parseTimestampToMs(ts);
            events.push({
              id: `EVD-${String(idx++).padStart(4, '0')}`,
              seqId: seqStr ? Number(seqStr) : null,
              sourceFile: fileObj.name,
              format: 'TXT',
              host,
              category: svc === 'sshd' || svc === 'sudo' ? 'Auth' : (svc === 'nginx' || svc === 'apache2' ? 'Web' : 'System'),
              eventType: `syslog:${svc}`,
              eventIdCode: null,
              user: userMatch ? userMatch[1].replace(/[:;,\]"']+$/, '') : '—',
              srcIp: ipMatch ? ipMatch[1] : '—',
              dstIp: host === 'LNX-WEB02' ? '10.10.2.14' : '—',
              dstPort: svc === 'sshd' ? 22 : (svc === 'nginx' || svc === 'apache2' ? 80 : null),
              bytes: 0,
              action,
              process: svc,
              message: msg,
              rawTimestamp: ts,
              rawEpochMs: Number.isFinite(parsedMs) ? parsedMs : Date.now() + idx * 1000,
              hasRealTimestamp: Number.isFinite(parsedMs),
              rawLine: line,
              hash: fastHash(line),
              tag: svc
            });
          } else if (clf) {
            const [, ip, user, ts, req, status, size] = clf;
            const parsedMs = parseTimestampToMs(ts);
            const code = Number(status);
            events.push({
              id: `EVD-${String(idx++).padStart(4, '0')}`,
              seqId: null,
              sourceFile: fileObj.name,
              format: 'TXT',
              host: fileObj.name.replace(/\.[^.]+$/, '') || 'WEB-SRV',
              category: 'Web',
              eventType: `http:${code}`,
              eventIdCode: code,
              user: user === '-' ? '—' : user,
              srcIp: ip,
              dstIp: '—',
              dstPort: 80,
              bytes: size === '-' ? 0 : Number(size),
              action: code >= 400 ? 'FAIL' : 'ALLOW',
              process: 'httpd',
              message: `"${req}" → HTTP ${code} (${size} B)`,
              rawTimestamp: ts,
              rawEpochMs: Number.isFinite(parsedMs) ? parsedMs : Date.now() + idx * 1000,
              hasRealTimestamp: Number.isFinite(parsedMs),
              rawLine: line,
              hash: fastHash(line),
              tag: code >= 400 ? 'http_error' : 'http_ok'
            });
          } else {
            // Generic TXT / Key=Value line fallback
            const tsMatch = line.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/);
            const ipMatch = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
            const hostKv = line.match(/(?:host|computer|device)=([^\s,;]+)/i);
            const userKv = line.match(/(?:user|username|account)=([^\s,;]+)/i);
            const procKv = line.match(/(?:proc|process|service|app)=([^\s,;]+)/i);
            const seqKv = line.match(/(?:seq|seq_id|record_id|#)(\d+)/i);
            const rawTs = tsMatch ? tsMatch[1] : '';
            const parsedMs = parseTimestampToMs(rawTs);
            events.push({
              id: `EVD-${String(idx++).padStart(4, '0')}`,
              seqId: seqKv ? Number(seqKv[1]) : null,
              sourceFile: fileObj.name,
              format: 'TXT',
              host: hostKv ? hostKv[1] : (fileObj.name.replace(/\.[^.]+$/, '') || 'CUSTOM-TXT'),
              category: 'Text',
              eventType: 'raw_line',
              eventIdCode: null,
              user: userKv ? userKv[1] : '—',
              srcIp: ipMatch ? ipMatch[1] : '—',
              dstIp: '—',
              dstPort: null,
              bytes: 0,
              action: /error|fail|deny|alert|unauth|block|clear|attack/i.test(line) ? 'FAIL' : 'INFO',
              process: procKv ? procKv[1] : '—',
              message: line,
              rawTimestamp: rawTs || '—',
              rawEpochMs: Number.isFinite(parsedMs) ? parsedMs : Date.now() + idx * 1000,
              hasRealTimestamp: Number.isFinite(parsedMs),
              rawLine: line,
              hash: fastHash(line),
              tag: ''
            });
          }
        }
      }

      return { format, events, error: null };
    },

    parseAll(files) {
      let all = [];
      const summaries = [];
      let nextIdx = 1;
      for (const f of files) {
        const res = this.parseFile(f, nextIdx);
        nextIdx += res.events.length;
        summaries.push({
          name: f.name,
          format: res.format,
          count: res.events.length,
          sizeKb: f.sizeKb || Math.round((f.content.length / 1024) * 10) / 10,
          error: res.error,
          sampleRaw: f.content.split('\n').slice(0, 6).join('\n')
        });
        all = all.concat(res.events);
      }
      return { events: all, fileSummaries: summaries };
    }
  };

  // =========================================================================
  // ENGINE 2: Time Normalization Engine
  // =========================================================================
  const TimeNormalizationEngine = {
    /**
     * offsetOverrides: { [host]: correctionSec } where normalizedMs = rawEpochMs - driftSec * 1000
     * Notice: if host clock is +258s fast, subtracting 258s restores true UTC!
     */
    normalize(events, offsetCorrections) {
      const normalized = events.map((ev) => {
        const driftSec = Number(offsetCorrections[ev.host] ?? 0);
        const normMs = ev.rawEpochMs - driftSec * 1000;
        const d = new Date(normMs);
        const iso = Number.isFinite(d.getTime()) ? d.toISOString().replace('T', ' ').replace('Z', ' UTC') : ev.rawTimestamp;
        return {
          ...ev,
          appliedDriftSec: driftSec,
          normalizedMs: normMs,
          normalizedIso: iso,
          shortTime: Number.isFinite(d.getTime()) ? d.toISOString().slice(11, 19) : '--:--:--',
          rawShortTime: Number.isFinite(new Date(ev.rawEpochMs).getTime()) ? new Date(ev.rawEpochMs).toISOString().slice(11, 19) : '--:--:--'
        };
      });

      // Compute raw order vs normalized order rank inversions on key events
      const rawSorted = [...normalized].sort((a, b) => a.rawEpochMs - b.rawEpochMs);
      const normSorted = [...normalized].sort((a, b) => a.normalizedMs - b.normalizedMs);

      const rawRank = new Map();
      rawSorted.forEach((e, i) => rawRank.set(e.id, i));
      let movedEvents = 0;
      let totalRankShift = 0;
      normSorted.forEach((e, i) => {
        const shift = Math.abs(i - rawRank.get(e.id));
        if (shift > 5) movedEvents++;
        totalRankShift += shift;
      });

      // Check 4 concrete causal paradoxes that occur when clocks are un-normalized
      const findFirst = (pred) => normSorted.find(pred);
      const paradoxChecks = [
        {
          label: 'Firewall SSH Allowed before Linux Login Accepted',
          a: findFirst((e) => e.tag === 'ssh_session_established'),
          b: findFirst((e) => e.process === 'sshd' && /Accepted password for deploy/.test(e.message))
        },
        {
          label: 'RDP Pivot before PowerShell execution',
          a: findFirst((e) => e.dstPort === 3389 && /lateral_rdp/.test(e.tag)),
          b: findFirst((e) => e.process === 'powershell.exe' && /EncodedCommand/.test(e.message))
        },
        {
          label: 'DC-01 Log Cleared before Finance 7z Staging',
          a: findFirst((e) => e.eventIdCode === 1102),
          b: findFirst((e) => e.process === '7z.exe')
        },
        {
          label: 'Archive 7z Staging before 842 MB Exfil',
          a: findFirst((e) => e.process === '7z.exe'),
          b: findFirst((e) => e.bytes > 200000000)
        }
      ].filter((p) => p.a && p.b).map((p) => ({
        label: p.label,
        rawOk: p.a.rawEpochMs <= p.b.rawEpochMs,
        normOk: p.a.normalizedMs <= p.b.normalizedMs,
        aHost: p.a.host,
        bHost: p.b.host,
        aRaw: p.a.rawShortTime,
        bRaw: p.b.rawShortTime,
        aNorm: p.a.shortTime,
        bNorm: p.b.shortTime,
        aLabel: p.a.process,
        bLabel: p.b.process
      }));

      const rawParadoxCount = paradoxChecks.filter((p) => !p.rawOk).length;
      const normParadoxCount = paradoxChecks.filter((p) => !p.normOk).length;

      return {
        events: normSorted,
        movedEvents,
        avgRankShift: normalized.length ? Math.round(totalRankShift / normalized.length) : 0,
        paradoxChecks,
        rawParadoxCount,
        normParadoxCount
      };
    }
  };

  // =========================================================================
  // ENGINE 3: Threat Detection Engine (Sigma-inspired Open Rules)
  // =========================================================================
  const SIGMA_RULES = [
    {
      id: 'CT-R01',
      title: 'SSH Brute Force Password Spray',
      mitreTactic: 'Credential Access',
      mitreId: 'T1110',
      severity: 'HIGH',
      weight: 0.78,
      description: 'Multiple failed SSH authentication attempts from external IP targeting privileged or service accounts.',
      falsePositiveNote: 'Verify if IP belongs to an authorized vulnerability scanner.',
      sigmaYaml: `title: SSH Brute Force Password Spray\nstatus: experimental\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  selection:\n    message|contains: 'Failed password'\n    src_ip|re: '^(?!10\\.)'\n  timeframe: 5m\n  condition: selection | count() > 5`,
      match: (e) => ((/failed password|invalid user|authentication fail|login fail|access denied|\bunauthorized\b|HTTP\/\d\.\d"\s+401\b/i.test(e.message)) && !/^10\./.test(e.srcIp) && e.eventIdCode !== 4625) || (e.eventIdCode === 4625 && !/^10\./.test(e.srcIp))
    },
    {
      id: 'CT-R02',
      title: 'External SSH Successful Compromise',
      mitreTactic: 'Initial Access',
      mitreId: 'T1078',
      severity: 'CRITICAL',
      weight: 0.94,
      description: 'Successful password login from an untrusted external IP immediately following brute-force failures.',
      falsePositiveNote: 'Cross-check VPN / authorized contractor IP allowlist.',
      sigmaYaml: `title: External SSH Successful Login\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  selection:\n    message|contains: 'Accepted password'\n    src_ip|not_private: true\n  condition: selection`,
      match: (e) => e.process === 'sshd' && /Accepted password/i.test(e.message) && !/^10\./.test(e.srcIp)
    },
    {
      id: 'CT-R03',
      title: 'Remote Script Fetch & Pipe to Shell',
      mitreTactic: 'Execution',
      mitreId: 'T1059.004',
      severity: 'CRITICAL',
      weight: 0.92,
      description: 'curl/wget downloading content from external IP and piping directly into bash, or reading /etc/shadow.',
      falsePositiveNote: 'Rare in production; confirm change-ticket if CI/CD bootstrap.',
      sigmaYaml: `title: Curl Pipe to Bash / Shadow Read\nlogsource:\n  product: linux\ndetection:\n  selection:\n    message|contains:\n      - 'curl -fsSL'\n      - '/etc/shadow'\n  condition: selection`,
      match: (e) => /(curl|wget).*(\|\s*(ba)?sh)/i.test(e.message) || /\/etc\/shadow/i.test(e.message)
    },
    {
      id: 'CT-R04',
      title: 'Encoded Hidden PowerShell Execution',
      mitreTactic: 'Execution',
      mitreId: 'T1059.001',
      severity: 'HIGH',
      weight: 0.88,
      description: 'PowerShell launched with -EncodedCommand and hidden window flags indicative of fileless payload staging.',
      falsePositiveNote: 'Some SCCM scripts use encoding; verify parent process.',
      sigmaYaml: `title: Suspicious Encoded PowerShell\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: 'powershell.exe'\n    CommandLine|contains|all:\n      - '-W Hidden'\n      - '-EncodedCommand'\n  condition: selection`,
      match: (e) => /powershell/i.test(e.message + ' ' + e.process) && /encodedcommand|-enc\b|-w\s+hidden/i.test(e.message)
    },
    {
      id: 'CT-R05',
      title: 'LSASS Memory Dump / Ticket Export',
      mitreTactic: 'Credential Access',
      mitreId: 'T1003.001',
      severity: 'CRITICAL',
      weight: 0.96,
      description: 'Use of comsvcs.dll MiniDump against LSASS or Kerberos ticket export via klist.',
      falsePositiveNote: 'Extremely low false-positive rate in enterprise environments.',
      sigmaYaml: `title: LSASS Dump via Comsvcs MiniDump\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains:\n      - 'comsvcs.dll, MiniDump'\n      - 'klist.exe tickets /export'\n  condition: selection`,
      match: (e) => /comsvcs\.dll.*MiniDump|klist\.exe.*\/export/i.test(e.message)
    },
    {
      id: 'CT-R06',
      title: 'Lateral Movement (RDP / SMB PsExec)',
      mitreTactic: 'Lateral Movement',
      mitreId: 'T1021.002',
      severity: 'HIGH',
      weight: 0.87,
      description: 'Internal workstation initiating RDP/SMB lateral sessions and installing PSEXESVC on Domain Controller.',
      falsePositiveNote: 'Confirm whether IT admin maintenance window was active.',
      sigmaYaml: `title: PsExec Service & Lateral SMB\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    EventID: 7045\n    Message|contains: 'PSEXESVC'\n  condition: selection`,
      match: (e) => (e.eventIdCode === 7045 && /PSEXESVC/i.test(e.message)) || /lateral_rdp|smb_psexec_lateral|smb_fileshare_access/i.test(e.tag) || (e.eventIdCode === 4624 && /NTLM lateral SMB/i.test(e.message))
    },
    {
      id: 'CT-R07',
      title: 'Audit Log Clearing / Anti-Forensics',
      mitreTactic: 'Defense Evasion',
      mitreId: 'T1070.001',
      severity: 'CRITICAL',
      weight: 0.98,
      description: 'Windows Security Event Log wiped using wevtutil.exe and Event ID 1102 audit record emitted.',
      falsePositiveNote: 'Should never occur outside scheduled archive rotation.',
      sigmaYaml: `title: Windows Security Audit Log Cleared\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    - EventID: 1102\n    - CommandLine|contains: 'wevtutil.exe cl Security'\n  condition: selection`,
      match: (e) => e.eventIdCode === 1102 || /wevtutil.*cl\s+security|audit log was cleared|rm\s+-rf\s+\/var\/log|log\s+(cleared|wiped|deleted)/i.test(e.message)
    },
    {
      id: 'CT-R08',
      title: 'Sensitive Archive Staging (7-Zip)',
      mitreTactic: 'Collection',
      mitreId: 'T1560.001',
      severity: 'HIGH',
      weight: 0.84,
      description: 'Password-protected archive created from Finance shared directory into ProgramData staging path.',
      falsePositiveNote: 'Check if Finance backup team runs scheduled encrypted jobs.',
      sigmaYaml: `title: Password-Protected Finance Archive\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '7z.exe'\n    CommandLine|contains: 'Finance'\n  condition: selection`,
      match: (e) => /7z\.exe/i.test(e.process) && /Finance/i.test(e.message)
    },
    {
      id: 'CT-R09',
      title: 'High-Volume External Data Exfiltration',
      mitreTactic: 'Exfiltration',
      mitreId: 'T1041',
      severity: 'CRITICAL',
      weight: 0.95,
      description: 'Sustained >200 MB outbound encrypted TLS transfers from internal file server to unknown external IP.',
      falsePositiveNote: 'Exclude approved cloud backup endpoints (S3/Azure/Drive).',
      sigmaYaml: `title: Large Outbound TLS Exfiltration Burst\nlogsource:\n  category: network_connection\ndetection:\n  selection:\n    bytes|gt: 200000000\n    dst_ip|not_private: true\n  condition: selection`,
      match: (e) => e.bytes > 200000000 && !/^10\./.test(e.dstIp)
    },
    {
      id: 'CT-R10',
      title: 'External Stage Fetch & Recon Enumeration',
      mitreTactic: 'Discovery',
      mitreId: 'T1033',
      severity: 'MEDIUM',
      weight: 0.65,
      description: 'Account/privilege enumeration (whoami /priv, net localgroup) or outbound HTTP fetch to attacker C2.',
      falsePositiveNote: 'Common during troubleshooting; correlates strongly with R02–R04.',
      sigmaYaml: `title: Recon & External Stage Fetch\ndetection:\n  selection:\n    message|contains:\n      - 'whoami.exe /priv'\n      - 'external_http_stage_fetch'\n      - 'dir /s'\n  condition: selection`,
      match: (e) => /whoami(\.exe)?\s+\/priv|net\s+localgroup|external_http_stage_fetch|dir \/s \\\\FILE-SRV01/i.test(e.message) || /external_http_stage_fetch/i.test(e.tag)
    }
  ];

  const ThreatDetectionEngine = {
    rules: SIGMA_RULES,
    detect(events, enabledRuleIds = null) {
      const activeRules = enabledRuleIds
        ? SIGMA_RULES.filter((r) => enabledRuleIds.has(r.id))
        : SIGMA_RULES;

      const alerts = [];
      const eventAlertMap = new Map();
      const ruleHitCounts = {};
      SIGMA_RULES.forEach((r) => { ruleHitCounts[r.id] = 0; });

      for (const ev of events) {
        for (const rule of activeRules) {
          if (rule.match(ev)) {
            ruleHitCounts[rule.id] = (ruleHitCounts[rule.id] || 0) + 1;
            const alert = {
              alertId: `ALT-${String(alerts.length + 1).padStart(3, '0')}`,
              ruleId: rule.id,
              title: rule.title,
              mitreTactic: rule.mitreTactic,
              mitreId: rule.mitreId,
              severity: rule.severity,
              eventId: ev.id,
              event: ev
            };
            alerts.push(alert);
            if (!eventAlertMap.has(ev.id)) eventAlertMap.set(ev.id, []);
            eventAlertMap.get(ev.id).push(alert);
          }
        }
      }

      const flaggedEventIds = new Set(eventAlertMap.keys());
      const noiseReductionPct = events.length
        ? Math.round(((events.length - flaggedEventIds.size) / events.length) * 1000) / 10
        : 0;

      const hasKnownChain = events.some((e) => e.host === 'LNX-WEB02') && events.some((e) => e.host === 'DC-01') && events.some((e) => e.host === 'FILE-SRV01');
      let nodes;
      let edges;

      if (hasKnownChain) {
        nodes = [
          { id: '185.220.101.44', label: '185.220.101.44', sub: 'Outside Attacker', type: 'attacker', x: 90, y: 190 },
          { id: 'LNX-WEB02', label: 'LNX-WEB02', sub: 'Website Computer', type: 'compromised', x: 270, y: 190 },
          { id: 'WS-014', label: 'WS-014', sub: 'Finance Staff PC', type: 'compromised', x: 465, y: 190 },
          { id: 'DC-01', label: 'DC-01', sub: 'Main Login Server', type: 'critical', x: 665, y: 95 },
          { id: 'FILE-SRV01', label: 'FILE-SRV01', sub: 'Company Files Server', type: 'critical', x: 665, y: 285 },
          { id: '91.214.124.18', label: '91.214.124.18', sub: 'Data Sent Here', type: 'exfil', x: 880, y: 190 }
        ];
        edges = [
          { id: 'E1', from: '185.220.101.44', to: 'LNX-WEB02', label: 'Guessed password and broke in', mitre: 'Broke In', severity: 'CRITICAL', claimId: 'CLM-01' },
          { id: 'E2', from: 'LNX-WEB02', to: '91.214.124.18', label: 'Downloaded a bad script from outside', mitre: 'Got Bad Script', severity: 'HIGH', claimId: 'CLM-02', curved: -110 },
          { id: 'E3', from: 'LNX-WEB02', to: 'WS-014', label: 'Moved to Finance PC & ran hidden script', mitre: 'Jumped to PC', severity: 'HIGH', claimId: 'CLM-03' },
          { id: 'E4', from: 'WS-014', to: 'DC-01', label: 'Entered Main Server & erased logs', mitre: 'Erased Logs', severity: 'CRITICAL', claimId: 'CLM-04' },
          { id: 'E5', from: 'WS-014', to: 'FILE-SRV01', label: 'Searched Finance files & zipped them', mitre: 'Packed Files', severity: 'HIGH', claimId: 'CLM-05' },
          { id: 'E6', from: 'FILE-SRV01', to: '91.214.124.18', label: 'Sent 842 MB of files outside', mitre: 'Stole 842 MB', severity: 'CRITICAL', claimId: 'CLM-06' }
        ];
      } else {
        // Dynamically build a simple Map from ANY user-uploaded logs!
        const simpleAction = {
          'CT-R01': 'Password Guessing',
          'CT-R02': 'Broke In',
          'CT-R03': 'Got Bad Script',
          'CT-R04': 'Hidden Script',
          'CT-R05': 'Stole Passwords',
          'CT-R06': 'Jumped Between PCs',
          'CT-R07': 'Erased Logs',
          'CT-R08': 'Packed Files',
          'CT-R09': 'Sent Large Data',
          'CT-R10': 'Looked Around'
        };
        const entityMap = new Map();
        const edgeMap = new Map();
        const alertEvents = alerts.map((a) => ({ a, e: a.event }));
        const sourceList = alertEvents.length ? alertEvents : events.slice(0, 10).map((e) => ({ a: null, e }));
        for (const { a, e } of sourceList) {
          const from = e.srcIp && e.srcIp !== '—' ? e.srcIp : e.host;
          const to = e.dstIp && e.dstIp !== '—' && e.dstIp !== from ? e.dstIp : e.host;
          const isExternal = /^\d+\./.test(from) && !/^10\.|^192\.168\.|^172\./.test(from);
          if (!entityMap.has(from)) entityMap.set(from, { id: from, type: isExternal ? 'attacker' : 'compromised', sub: isExternal ? 'Outside IP' : e.sourceFile });
          if (!entityMap.has(to)) entityMap.set(to, { id: to, type: 'critical', sub: 'Target Computer' });
          if (from !== to) {
            const key = `${from}->${to}`;
            if (!edgeMap.has(key)) {
              const shortLbl = a ? (simpleAction[a.ruleId] || a.title) : (e.process && e.process !== '—' ? e.process : 'Connected');
              edgeMap.set(key, {
                from, to,
                label: a ? a.title : (e.process || 'Connected to computer'),
                mitre: shortLbl,
                severity: a ? a.severity : 'HIGH',
                claimId: a ? `CLM-${a.ruleId}` : ''
              });
            }
          }
        }
        const rawNodes = [...entityMap.values()].slice(0, 6);
        nodes = rawNodes.map((n, i) => ({
          id: n.id,
          label: n.id,
          sub: n.sub || 'Computer',
          type: n.type,
          x: rawNodes.length === 1 ? 485 : 110 + (i * (750 / Math.max(1, rawNodes.length - 1))),
          y: i % 2 === 0 ? 190 : 125
        }));
        const nodeIdSet = new Set(nodes.map((n) => n.id));
        edges = [...edgeMap.values()].filter((ed) => nodeIdSet.has(ed.from) && nodeIdSet.has(ed.to)).slice(0, 6).map((ed, i) => ({
          ...ed,
          id: `E${i + 1}`
        }));
      }

      // ------------------------------------------------------------------
      // NOISE & FALSE-ALARM DETECTION ("Normal can look risky, attacks can look normal")
      // ------------------------------------------------------------------
      const falseAlarms = [];
      const hiddenRisks = [];
      const normalCounts = {
        'Routine Logins & Logoffs': 0,
        'Web Page Visits': 0,
        'Normal App Launches': 0,
        'Background System Tasks': 0,
        'Normal Internet Traffic': 0,
        'Other Safe Logs': 0
      };

      for (const ev of events) {
        const isFlagged = flaggedEventIds.has(ev.id);
        const msg = ev.message || '';

        if (isFlagged) {
          // Flagged attack using an everyday normal tool or valid user/service account!
          if (/powershell|rundll32|cmd\.exe|7z\.exe|wevtutil|klist/i.test(ev.process + ' ' + msg)) {
            hiddenRisks.push({
              eventId: ev.id, host: ev.host, shortTime: ev.shortTime, process: ev.process, user: ev.user,
              reason: `Uses normal built-in tool "${ev.process}" to hide an attack.`
            });
          } else if (/Accepted password|svc_backup/i.test(msg + ' ' + ev.user)) {
            hiddenRisks.push({
              eventId: ev.id, host: ev.host, shortTime: ev.shortTime, process: ev.process, user: ev.user,
              reason: `Looks like a valid login ("${ev.user}"), but comes from a suspicious source or action.`
            });
          }
          continue;
        }

        // Unflagged logs that LOOK risky at first glance (False Alarms!)
        if (ev.eventIdCode === 4625 && /typo password/i.test(msg)) {
          falseAlarms.push({
            eventId: ev.id, host: ev.host, shortTime: ev.shortTime, label: 'One Wrong Password',
            reason: `Single mistyped password by "${ev.user}" from an internal office IP (${ev.srcIp}). Not a brute-force attack.`
          });
        } else if (/MsMpEng\.exe/i.test(ev.process)) {
          falseAlarms.push({
            eventId: ev.id, host: ev.host, shortTime: ev.shortTime, label: 'Antivirus Scan',
            reason: `Scheduled Windows Defender scan running normally on ${ev.host}.`
          });
        } else if (/ping\.exe/i.test(ev.process)) {
          falseAlarms.push({
            eventId: ev.id, host: ev.host, shortTime: ev.shortTime, label: 'Network Ping Check',
            reason: `Simple internal connection test by ${ev.user} — safe troubleshooting.`
          });
        } else if (ev.action === 'DENY' && /policy_block_scan/i.test(ev.tag || msg)) {
          falseAlarms.push({
            eventId: ev.id, host: ev.host, shortTime: ev.shortTime, label: 'Blocked Connection',
            reason: `Already stopped automatically by firewall policy — no breach occurred.`
          });
        } else if (/svc_monitoring|svc_backup/i.test(ev.user) && /Accepted publickey|successfully logged on/i.test(msg)) {
          falseAlarms.push({
            eventId: ev.id, host: ev.host, shortTime: ev.shortTime, label: 'Routine Service Login',
            reason: `Normal automated login from trusted internal IP (${ev.srcIp}).`
          });
        } else {
          // Pure everyday background noise grouped cleanly
          if (/logged on|logged off|Special privileges|Accepted publickey/i.test(msg)) normalCounts['Routine Logins & Logoffs']++;
          else if (/GET \/|HTTP\/1\.1/i.test(msg)) normalCounts['Web Page Visits']++;
          else if (/chrome\.exe|EXCEL\.EXE|Teams\.exe|OUTLOOK\.EXE|svchost\.exe/i.test(ev.process)) normalCounts['Normal App Launches']++;
          else if (/CRON|healthcheck|apt download|systemd/i.test(ev.process + ' ' + msg)) normalCounts['Background System Tasks']++;
          else if (/normal_outbound/i.test(ev.tag || msg) || ev.category === 'Network') normalCounts['Normal Internet Traffic']++;
          else normalCounts['Other Safe Logs']++;
        }
      }

      const totalNoise = Math.max(0, events.length - flaggedEventIds.size);
      const normalGroups = Object.entries(normalCounts)
        .filter(([, count]) => count > 0)
        .map(([label, count]) => ({
          label,
          count,
          pct: totalNoise ? Math.round((count / totalNoise) * 1000) / 10 : 0
        }))
        .sort((a, b) => b.count - a.count);

      return {
        alerts,
        flaggedEventIds,
        eventAlertMap,
        ruleHitCounts,
        noiseReductionPct,
        noiseStats: {
          totalNoise,
          falseAlarmCount: falseAlarms.length,
          hiddenRiskCount: hiddenRisks.length,
          pureNormalCount: Math.max(0, totalNoise - falseAlarms.length),
          normalGroups
        },
        falseAlarms,
        hiddenRisks,
        graph: { nodes, edges }
      };
    }
  };

  // =========================================================================
  // ENGINE 4: Log Gap Detection Engine
  // =========================================================================
  const LogGapDetectionEngine = {
    CAUSES: {
      CLEARED: 'Cleared by Attacker',
      OFFLINE: 'Computer Offline',
      DELETED_MISTAKE: 'Deleted by Mistake',
      NOT_RECORDED: 'Not Recorded'
    },

    detect(events) {
      const gaps = [];
      const byHost = new Map();

      for (const ev of events) {
        if (!byHost.has(ev.host)) byHost.set(ev.host, []);
        byHost.get(ev.host).push(ev);
      }

      // 1. Sequence Number Break Detection
      for (const [host, list] of byHost.entries()) {
        const withSeq = list.filter((e) => Number.isFinite(e.seqId)).sort((a, b) => a.seqId - b.seqId);
        for (let i = 1; i < withSeq.length; i++) {
          const prev = withSeq[i - 1];
          const cur = withSeq[i];
          const diff = cur.seqId - prev.seqId;
          if (diff > 1) {
            const missingCount = diff - 1;
            const windowEvents = events.filter((e) => e.normalizedMs >= prev.normalizedMs - 120000 && e.normalizedMs <= cur.normalizedMs + 120000);
            const hasClearArtifact = windowEvents.some((e) => e.eventIdCode === 1102 || /wevtutil.*cl/i.test(e.message));
            const hasCleanupMistake = windowEvents.some((e) => /clean_old_logs\.bat/i.test(e.message));
            const hasNotRecordedPolicy = windowEvents.some((e) => /not_recorded/i.test(e.tag) || /not_recorded/i.test(e.message));

            let cause = this.CAUSES.DELETED_MISTAKE;
            let severity = 'MEDIUM';
            let confidence = 74;
            let explanation = `Sequence numbering jumped from #${prev.seqId} to #${cur.seqId} (${missingCount} missing entries).`;

            if (hasClearArtifact) {
              cause = this.CAUSES.CLEARED;
              severity = 'CRITICAL';
              confidence = 97;
              explanation = `Windows Audit Log Cleared (Event ID 1102) & wevtutil.exe detected immediately before ${missingCount} sequence IDs disappeared (#${prev.seqId} → #${cur.seqId}).`;
            } else if (hasCleanupMistake) {
              cause = this.CAUSES.DELETED_MISTAKE;
              severity = 'MEDIUM';
              confidence = 82;
              explanation = `Maintenance script clean_old_logs.bat executed by it_intern immediately prior to ${missingCount} missing entries (#${prev.seqId} → #${cur.seqId}). No attacker indicators found in window.`;
            } else if (hasNotRecordedPolicy) {
              cause = this.CAUSES.NOT_RECORDED;
              severity = 'LOW';
              confidence = 86;
              explanation = `Firewall policy logged east-west VLAN sampling disabled before sequence jump #${prev.seqId} → #${cur.seqId} (${missingCount} unrecorded events).`;
            }

            gaps.push({
              id: `GAP-${String(gaps.length + 1).padStart(2, '0')}`,
              type: 'Sequence Break',
              host,
              sourceFile: prev.sourceFile,
              startSeq: prev.seqId,
              endSeq: cur.seqId,
              missingCount,
              startMs: prev.normalizedMs,
              endMs: cur.normalizedMs,
              startTime: prev.shortTime,
              endTime: cur.shortTime,
              durationSec: Math.max(0, Math.round((cur.normalizedMs - prev.normalizedMs) / 1000)),
              cause,
              severity,
              confidence,
              explanation,
              beforeEventId: prev.id,
              afterEventId: cur.id
            });
          }
        }

        // 2. Heartbeat Silence / Offline Window Detection (> 10 minutes gap)
        const sortedTime = [...list].sort((a, b) => a.normalizedMs - b.normalizedMs);
        for (let i = 1; i < sortedTime.length; i++) {
          const prev = sortedTime[i - 1];
          const cur = sortedTime[i];
          const gapSec = Math.round((cur.normalizedMs - prev.normalizedMs) / 1000);
          if (gapSec >= 600) {
            const hasReboot = /Shutting down|Startup finished/i.test(prev.message + ' ' + cur.message);
            gaps.push({
              id: `GAP-${String(gaps.length + 1).padStart(2, '0')}`,
              type: 'Silence Window',
              host,
              sourceFile: prev.sourceFile,
              startSeq: prev.seqId,
              endSeq: cur.seqId,
              missingCount: Math.round(gapSec / 25), // estimated missed heartbeats
              startMs: prev.normalizedMs,
              endMs: cur.normalizedMs,
              startTime: prev.shortTime,
              endTime: cur.shortTime,
              durationSec: gapSec,
              cause: hasReboot ? this.CAUSES.OFFLINE : this.CAUSES.NOT_RECORDED,
              severity: hasReboot ? 'LOW' : 'MEDIUM',
              confidence: hasReboot ? 93 : 68,
              explanation: hasReboot
                ? `Host emitted graceful shutdown log followed by ${Math.round(gapSec / 60)}m ${gapSec % 60}s silence and kernel Startup finished event. Confirmed scheduled reboot / offline.`
                : `No telemetry received for ${Math.round(gapSec / 60)} minutes between ${prev.shortTime} and ${cur.shortTime}.`,
              beforeEventId: prev.id,
              afterEventId: cur.id
            });
          }
        }
      }

      // Build sequence strip metadata per host
      const hostStrips = [];
      for (const [host, list] of byHost.entries()) {
        const withSeq = list.filter((e) => Number.isFinite(e.seqId)).sort((a, b) => a.seqId - b.seqId);
        if (!withSeq.length) continue;
        const minSeq = withSeq[0].seqId;
        const maxSeq = withSeq[withSeq.length - 1].seqId;
        const hostGaps = gaps.filter((g) => g.host === host && g.type === 'Sequence Break');
        hostStrips.push({
          host,
          sourceFile: withSeq[0].sourceFile,
          minSeq,
          maxSeq,
          observedCount: withSeq.length,
          expectedCount: maxSeq - minSeq + 1,
          missingCount: Math.max(0, (maxSeq - minSeq + 1) - withSeq.length),
          gaps: hostGaps
        });
      }

      const causeCounts = {
        'Cleared by Attacker': 0,
        'Computer Offline': 0,
        'Deleted by Mistake': 0,
        'Not Recorded': 0
      };
      gaps.forEach((g) => { causeCounts[g.cause] = (causeCounts[g.cause] || 0) + 1; });

      return {
        gaps: gaps.sort((a, b) => {
          const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
          return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
        }),
        hostStrips,
        causeCounts
      };
    }
  };

  // =========================================================================
  // ENGINE 5: Evidence Verification Engine + Counterfactual Ablation Lab
  // ("What is new: remove any proof and see if the finding still holds")
  // =========================================================================
  const EvidenceVerificationEngine = {
    buildClaims(events, alerts) {
      const pick = (pred, limit = 6) => events.filter(pred).slice(0, limit);
      const makeItem = (ev, role, weight, clause) => ({
        eventId: ev.id,
        role, // 'PRIMARY' | 'CORROBORATING' | 'CONTEXT'
        weight,
        clause,
        host: ev.host,
        sourceFile: ev.sourceFile,
        shortTime: ev.shortTime,
        summary: ev.message.slice(0, 110),
        hash: ev.hash,
        event: ev
      });

      const claims = [];

      // Claim 1: SSH Brute Force & Compromise
      const sshFails = pick((e) => e.process === 'sshd' && /Failed password.*185\.220\.101\.44/.test(e.message), 3);
      const sshAccept = pick((e) => e.process === 'sshd' && /Accepted password for deploy/.test(e.message), 1);
      const fwSsh = pick((e) => e.tag === 'ssh_session_established', 1);
      const c1Proofs = [
        ...sshAccept.map((e) => makeItem(e, 'PRIMARY', 46, 'Successful external SSH logon')),
        ...fwSsh.map((e) => makeItem(e, 'CORROBORATING', 24, 'Firewall inbound TCP/22 session')),
        ...sshFails.map((e, i) => makeItem(e, i === 0 ? 'CORROBORATING' : 'CONTEXT', 10, `Preceding failed attempt #${i + 1}`))
      ];
      if (c1Proofs.length) {
        claims.push({
          id: 'CLM-01',
          stage: 'Stage 1 · Initial Access',
          mitre: 'T1110 / T1078',
          severity: 'CRITICAL',
          statement: 'Attacker at 185.220.101.44 brute-forced SSH on LNX-WEB02 and gained access as user "deploy".',
          requiredThreshold: 60,
          minPrimaryCount: 1,
          proofs: c1Proofs
        });
      }

      // Claim 2: Remote Payload Execution & /etc/shadow access
      const curlPipe = pick((e) => /curl -fsSL/.test(e.message), 1);
      const fwStage = pick((e) => e.tag === 'external_http_stage_fetch', 1);
      const shadowRead = pick((e) => /\/etc\/shadow/.test(e.message), 1);
      const c2Proofs = [
        ...curlPipe.map((e) => makeItem(e, 'PRIMARY', 44, 'Shell executed remote curl | bash')),
        ...fwStage.map((e) => makeItem(e, 'CORROBORATING', 28, 'Outbound HTTP fetch to 91.214.124.18')),
        ...shadowRead.map((e) => makeItem(e, 'PRIMARY', 28, 'Root sudo read of /etc/shadow'))
      ];
      if (c2Proofs.length) {
        claims.push({
          id: 'CLM-02',
          stage: 'Stage 2 · Execution',
          mitre: 'T1059.004',
          severity: 'HIGH',
          statement: 'Compromised "deploy" account fetched a malicious stage script from 91.214.124.18 and accessed /etc/shadow.',
          requiredThreshold: 55,
          minPrimaryCount: 1,
          proofs: c2Proofs
        });
      }

      // Claim 3: Pivot to WS-014 & Credential Dumping
      const rdpPivot = pick((e) => e.tag === 'lateral_rdp_internal', 1);
      const psEnc = pick((e) => /EncodedCommand/.test(e.message), 1);
      const lsassDump = pick((e) => /MiniDump/.test(e.message), 1);
      const klist = pick((e) => /klist\.exe.*\/export/.test(e.message), 1);
      const c3Proofs = [
        ...rdpPivot.map((e) => makeItem(e, 'CORROBORATING', 20, 'Internal RDP flow LNX-WEB02 → WS-014')),
        ...psEnc.map((e) => makeItem(e, 'CORROBORATING', 24, 'Hidden encoded PowerShell execution')),
        ...lsassDump.map((e) => makeItem(e, 'PRIMARY', 42, 'LSASS memory dump via comsvcs.dll')),
        ...klist.map((e) => makeItem(e, 'CONTEXT', 14, 'Kerberos ticket export via klist'))
      ];
      if (c3Proofs.length) {
        claims.push({
          id: 'CLM-03',
          stage: 'Stage 3 · Credential Access',
          mitre: 'T1003.001',
          severity: 'CRITICAL',
          statement: 'Attacker pivoted to WS-014, ran encoded PowerShell, and dumped LSASS credentials to harvest privileged tokens.',
          requiredThreshold: 58,
          minPrimaryCount: 1,
          proofs: c3Proofs
        });
      }

      // Claim 4: Lateral Movement to DC-01 & Anti-Forensic Log Clearing
      const smbDc = pick((e) => e.tag === 'smb_psexec_lateral', 1);
      const psexec = pick((e) => e.eventIdCode === 7045 && /PSEXESVC/.test(e.message), 1);
      const wevt = pick((e) => /wevtutil\.exe cl Security/.test(e.message), 1);
      const ev1102 = pick((e) => e.eventIdCode === 1102, 1);
      const c4Proofs = [
        ...smbDc.map((e) => makeItem(e, 'CONTEXT', 14, 'SMB port 445 traffic WS-014 → DC-01')),
        ...psexec.map((e) => makeItem(e, 'CORROBORATING', 22, 'PsExec service installed (Event 7045)')),
        ...wevt.map((e) => makeItem(e, 'PRIMARY', 30, 'Process creation: wevtutil cl Security')),
        ...ev1102.map((e) => makeItem(e, 'PRIMARY', 34, 'Audit log cleared (Event 1102)'))
      ];
      if (c4Proofs.length) {
        claims.push({
          id: 'CLM-04',
          stage: 'Stage 4 · Lateral & Defense Evasion',
          mitre: 'T1021.002 / T1070.001',
          severity: 'CRITICAL',
          statement: 'Using svc_backup, the attacker moved laterally to DC-01 via PsExec and intentionally cleared the Security Event Log.',
          requiredThreshold: 60,
          minPrimaryCount: 1,
          proofs: c4Proofs
        });
      }

      // Claim 5: Finance Share Reconnaissance & 7z Archive Staging
      const smbFile = pick((e) => e.tag === 'smb_fileshare_access', 1);
      const dirScan = pick((e) => /dir \/s \\\\FILE-SRV01/.test(e.message), 1);
      const zipStage = pick((e) => /7z\.exe/.test(e.process), 1);
      const c5Proofs = [
        ...smbFile.map((e) => makeItem(e, 'CORROBORATING', 22, 'SMB access WS-014 → FILE-SRV01')),
        ...dirScan.map((e) => makeItem(e, 'CORROBORATING', 24, 'Recursive listing of Payroll share')),
        ...zipStage.map((e) => makeItem(e, 'PRIMARY', 54, 'Encrypted 7z archive of Finance data'))
      ];
      if (c5Proofs.length) {
        claims.push({
          id: 'CLM-05',
          stage: 'Stage 5 · Collection',
          mitre: 'T1560.001',
          severity: 'HIGH',
          statement: 'Attacker enumerated Finance payroll shares on FILE-SRV01 and staged an encrypted archive (finance_q4_dump.zip).',
          requiredThreshold: 55,
          minPrimaryCount: 1,
          proofs: c5Proofs
        });
      }

      // Claim 6: Data Exfiltration to External C2
      const exfilBursts = pick((e) => e.bytes > 200000000 && !/^10\./.test(e.dstIp), 3);
      const c6Proofs = exfilBursts.map((e, i) =>
        makeItem(
          e,
          i === 0 ? 'PRIMARY' : 'CORROBORATING',
          i === 0 ? 36 : 32,
          `TLS burst #${i + 1}: ${Math.round(e.bytes / 1048576)} MB → ${e.dstIp}`
        )
      );
      if (c6Proofs.length) {
        claims.push({
          id: 'CLM-06',
          stage: 'Stage 6 · Exfiltration',
          mitre: 'T1041',
          severity: 'CRITICAL',
          statement: '842 MB of staged corporate data was exfiltrated over TLS/443 from FILE-SRV01 to external C2 91.214.124.18.',
          requiredThreshold: 60,
          minPrimaryCount: 1,
          proofs: c6Proofs
        });
      }

      // If user uploaded custom logs that didn't match the 6 built-in narrative claims,
      // dynamically synthesize proof-linked claims directly from matched Sigma alerts!
      if (!claims.length && alerts && alerts.length) {
        const byRule = new Map();
        for (const a of alerts) {
          if (!byRule.has(a.ruleId)) byRule.set(a.ruleId, []);
          byRule.get(a.ruleId).push(a);
        }
        let cIdx = 1;
        for (const [ruleId, list] of byRule.entries()) {
          const first = list[0];
          const sample = list.slice(0, 5);
          const proofs = sample.map((a, i) =>
            makeItem(a.event, i === 0 ? 'PRIMARY' : 'CORROBORATING', i === 0 ? 45 : 22, `${a.title} match #${i + 1}`)
          );
          claims.push({
            id: `CLM-${ruleId}`,
            stage: `Finding ${cIdx++} · ${first.mitreTactic}`,
            mitre: first.mitreId,
            severity: first.severity,
            statement: `${first.title} detected across ${list.length} record(s) on ${[...new Set(list.map((x) => x.event.host))].slice(0, 3).join(', ')}.`,
            requiredThreshold: 55,
            minPrimaryCount: 1,
            proofs
          });
        }
      }

      return claims;
    },

    evaluateClaim(claim, removedEventIds) {
      const totalWeight = claim.proofs.reduce((s, p) => s + p.weight, 0) || 1;
      const activeProofs = claim.proofs.filter((p) => !removedEventIds.has(p.eventId));
      const removedProofs = claim.proofs.filter((p) => removedEventIds.has(p.eventId));
      const activeWeight = activeProofs.reduce((s, p) => s + p.weight, 0);
      const primaryActive = activeProofs.filter((p) => p.role === 'PRIMARY').length;
      const confidence = Math.round((activeWeight / totalWeight) * 100);

      let verdict = 'PROVEN';
      let reason = 'All required primary & corroborating proof criteria satisfied.';

      if (activeProofs.length === 0) {
        verdict = 'COLLAPSED';
        reason = 'Zero supporting log records remain — claim is completely unproven.';
      } else if (primaryActive < claim.minPrimaryCount && confidence < claim.requiredThreshold) {
        verdict = 'COLLAPSED';
        reason = 'Primary keystone proof removed and remaining evidence falls below confidence threshold.';
      } else if (primaryActive < claim.minPrimaryCount) {
        verdict = 'WEAKENED';
        reason = 'Primary direct proof removed — only circumstantial / corroborating clues remain.';
      } else if (confidence < claim.requiredThreshold) {
        verdict = 'COLLAPSED';
        reason = `Evidence weight (${confidence}%) dropped below required ${claim.requiredThreshold}% verification threshold.`;
      } else if (removedProofs.length > 0 && confidence < 85) {
        verdict = 'WEAKENED';
        reason = `Still plausible (${confidence}%), but removing ${removedProofs.length} record(s) weakens confidence.`;
      }

      return {
        ...claim,
        activeProofs,
        removedProofs,
        confidence,
        baseConfidence: 100,
        verdict,
        reason
      };
    },

    /**
     * Auto-Ablation Sweep: tests removing EACH proof record individually
     * to discover Keystone (load-bearing), Reinforcing, and Redundant records!
     */
    runAblationSweep(claim) {
      const results = [];
      for (const proof of claim.proofs) {
        const testSet = new Set([proof.eventId]);
        const evalRes = this.evaluateClaim(claim, testSet);
        let impact = 'REDUNDANT';
        if (evalRes.verdict === 'COLLAPSED') impact = 'KEYSTONE';
        else if (evalRes.verdict === 'WEAKENED') impact = 'REINFORCING';
        results.push({
          eventId: proof.eventId,
          role: proof.role,
          clause: proof.clause,
          dropPct: 100 - evalRes.confidence,
          resultingConfidence: evalRes.confidence,
          resultingVerdict: evalRes.verdict,
          impact
        });
      }
      return results;
    }
  };

  global.CyberTraceEngines = {
    UniversalLogParser,
    TimeNormalizationEngine,
    ThreatDetectionEngine,
    LogGapDetectionEngine,
    EvidenceVerificationEngine,
    fastHash
  };
})(window);
