/**
 * CyberTrace X - Client-Side Account & Case History Manager
 * Stores user profiles, salted password hashes, and per-account saved
 * investigation history locally inside the browser (localStorage).
 */
(function (global) {
  'use strict';

  const STORE_KEY = 'cybertrace_accounts_v1';
  const SESSION_KEY = 'cybertrace_session_v1';
  const DEMO_EMAIL = 'investigator@cybertrace.local';
  const DEMO_PASS = 'cyber123';

  let currentEmail = null;

  function normEmail(email) {
    return String(email || '').trim().toLowerCase();
  }

  function randomSalt() {
    const arr = new Uint8Array(12);
    if (window.crypto && crypto.getRandomValues) {
      crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function fallbackHash(str) {
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= c + (h1 >>> 3);
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    return ((h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0')).repeat(2);
  }

  async function hashPassword(password, salt) {
    const input = `cybertrace::${salt}::${String(password || '')}`;
    if (window.crypto && crypto.subtle && window.TextEncoder) {
      try {
        const bytes = new TextEncoder().encode(input);
        const buf = await crypto.subtle.digest('SHA-256', bytes);
        return 'sha256:' + Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
      } catch (_err) {
        // Fall through to deterministic fallback if subtle crypto is blocked
      }
    }
    return 'fb:' + fallbackHash(input);
  }

  function loadStore() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && parsed.accounts) return parsed;
      }
    } catch (_err) {}
    return { accounts: {} };
  }

  function saveStore(store) {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(store));
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err && err.name === 'QuotaExceededError' ? 'quota' : (err ? err.message : 'storage_error') };
    }
  }

  function setSession(email, remember = true) {
    currentEmail = normEmail(email);
    const payload = JSON.stringify({ email: currentEmail, loginAt: new Date().toISOString() });
    try {
      localStorage.removeItem(SESSION_KEY);
      sessionStorage.removeItem(SESSION_KEY);
      if (remember) localStorage.setItem(SESSION_KEY, payload);
      else sessionStorage.setItem(SESSION_KEY, payload);
    } catch (_err) {}
  }

  function clearSession() {
    currentEmail = null;
    try {
      localStorage.removeItem(SESSION_KEY);
      sessionStorage.removeItem(SESSION_KEY);
    } catch (_err) {}
  }

  function readSessionEmail() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return parsed && parsed.email ? normEmail(parsed.email) : null;
    } catch (_err) {
      return null;
    }
  }

  function sanitizeUser(acc) {
    if (!acc) return null;
    return {
      email: acc.email,
      name: acc.name,
      role: acc.role || 'Investigator',
      createdAt: acc.createdAt,
      lastLoginAt: acc.lastLoginAt,
      loginCount: acc.loginCount || 0,
      historyCount: Array.isArray(acc.history) ? acc.history.length : 0
    };
  }

  function getInitials(name) {
    const parts = String(name || 'CT').trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return 'CT';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  async function init() {
    const store = loadStore();
    if (!store.accounts[DEMO_EMAIL]) {
      const salt = randomSalt();
      const passHash = await hashPassword(DEMO_PASS, salt);
      store.accounts[DEMO_EMAIL] = {
        email: DEMO_EMAIL,
        name: 'Alex Rivera',
        role: 'Lead Investigator',
        salt,
        passHash,
        createdAt: new Date().toISOString(),
        lastLoginAt: null,
        loginCount: 0,
        history: []
      };
      saveStore(store);
    }
    const saved = readSessionEmail();
    if (saved && store.accounts[saved]) {
      currentEmail = saved;
      return sanitizeUser(store.accounts[saved]);
    }
    currentEmail = null;
    return null;
  }

  function getCurrentUser() {
    if (!currentEmail) return null;
    const store = loadStore();
    return sanitizeUser(store.accounts[currentEmail]);
  }

  function getDemoCredentials() {
    return { email: DEMO_EMAIL, password: DEMO_PASS };
  }

  async function signUp({ name, email, role, password, remember = true }) {
    const cleanName = String(name || '').trim();
    const cleanEmail = normEmail(email);
    const cleanRole = String(role || 'Investigator').trim() || 'Investigator';
    const pass = String(password || '');

    if (cleanName.length < 2) return { ok: false, error: 'Please enter your name (at least 2 letters).' };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) return { ok: false, error: 'Please enter a valid email address.' };
    if (pass.length < 6) return { ok: false, error: 'Password must be at least 6 characters.' };

    const store = loadStore();
    if (store.accounts[cleanEmail]) {
      return { ok: false, error: 'An account with this email already exists. Try signing in.' };
    }

    const salt = randomSalt();
    const passHash = await hashPassword(pass, salt);
    const now = new Date().toISOString();
    store.accounts[cleanEmail] = {
      email: cleanEmail,
      name: cleanName,
      role: cleanRole,
      salt,
      passHash,
      createdAt: now,
      lastLoginAt: now,
      loginCount: 1,
      history: []
    };

    const res = saveStore(store);
    if (!res.ok) return { ok: false, error: 'Could not save account in browser storage.' };
    setSession(cleanEmail, remember);
    return { ok: true, user: sanitizeUser(store.accounts[cleanEmail]) };
  }

  async function signIn({ email, password, remember = true }) {
    const cleanEmail = normEmail(email);
    const pass = String(password || '');
    if (!cleanEmail || !pass) return { ok: false, error: 'Please enter both email and password.' };

    const store = loadStore();
    const acc = store.accounts[cleanEmail];
    if (!acc) return { ok: false, error: 'No account found for that email. Create a new account first.' };

    const computed = await hashPassword(pass, acc.salt);
    if (computed !== acc.passHash) {
      // Allow demo fallback even if hashed before/after subtle crypto changed context (http vs file://)
      if (cleanEmail === DEMO_EMAIL && pass === DEMO_PASS) {
        acc.passHash = computed;
      } else {
        return { ok: false, error: 'Incorrect password. Please try again.' };
      }
    }

    acc.lastLoginAt = new Date().toISOString();
    acc.loginCount = (acc.loginCount || 0) + 1;
    saveStore(store);
    setSession(cleanEmail, remember);
    return { ok: true, user: sanitizeUser(acc) };
  }

  function signOut() {
    clearSession();
  }

  function updateProfile({ name, role }) {
    if (!currentEmail) return { ok: false, error: 'Not signed in.' };
    const cleanName = String(name || '').trim();
    const cleanRole = String(role || 'Investigator').trim() || 'Investigator';
    if (cleanName.length < 2) return { ok: false, error: 'Name must be at least 2 letters.' };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc) return { ok: false, error: 'Account not found.' };
    acc.name = cleanName;
    acc.role = cleanRole;
    saveStore(store);
    return { ok: true, user: sanitizeUser(acc) };
  }

  async function changePassword({ currentPassword, newPassword }) {
    if (!currentEmail) return { ok: false, error: 'Not signed in.' };
    if (String(newPassword || '').length < 6) return { ok: false, error: 'New password must be at least 6 characters.' };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc) return { ok: false, error: 'Account not found.' };
    const check = await hashPassword(currentPassword, acc.salt);
    if (check !== acc.passHash) return { ok: false, error: 'Current password is incorrect.' };
    const salt = randomSalt();
    acc.salt = salt;
    acc.passHash = await hashPassword(newPassword, salt);
    saveStore(store);
    return { ok: true };
  }

  function getHistory() {
    if (!currentEmail) return [];
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    return acc && Array.isArray(acc.history) ? acc.history : [];
  }

  function saveCase(snapshot, existingHistoryId = null) {
    if (!currentEmail) return { ok: false, error: 'Sign in to save history.' };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc) return { ok: false, error: 'Account missing.' };
    if (!Array.isArray(acc.history)) acc.history = [];

    const now = new Date().toISOString();
    const id = existingHistoryId || `HIS-${Date.now().toString(36).toUpperCase()}-${Math.floor(Math.random() * 900 + 100)}`;

    const entry = {
      id,
      caseId: snapshot.caseId,
      caseTitle: snapshot.caseTitle,
      savedAt: now,
      eventCount: snapshot.eventCount || 0,
      alertCount: snapshot.alertCount || 0,
      gapCount: snapshot.gapCount || 0,
      provenCount: snapshot.provenCount || 0,
      claimCount: snapshot.claimCount || 0,
      noisePct: snapshot.noisePct || 0,
      removedProofIds: Array.isArray(snapshot.removedProofIds) ? [...snapshot.removedProofIds] : [],
      hostCorrections: { ...(snapshot.hostCorrections || {}) },
      enabledRules: Array.isArray(snapshot.enabledRules) ? [...snapshot.enabledRules] : [],
      fileMeta: (snapshot.fileMeta || []).map((f) => ({
        name: f.name, format: f.format, count: f.count, sizeKb: f.sizeKb
      })),
      files: (snapshot.files || []).map((f) => ({
        name: f.name, format: f.format, content: f.content, sizeKb: f.sizeKb
      })),
      filesOmitted: false
    };

    const existingIdx = acc.history.findIndex((h) => h.id === id);
    if (existingIdx >= 0) acc.history.splice(existingIdx, 1);
    acc.history.unshift(entry);
    // Keep most recent 25 cases per account
    if (acc.history.length > 25) acc.history.length = 25;

    let res = saveStore(store);
    if (!res.ok && res.error === 'quota') {
      // Retry without raw log file bodies so the summary history still persists!
      entry.files = [];
      entry.filesOmitted = true;
      res = saveStore(store);
      if (res.ok) return { ok: true, entry, warning: 'Saved summary only (log files exceeded browser storage limit).' };
    }
    if (!res.ok) return { ok: false, error: 'Browser storage is full. Try deleting an old history item.' };
    return { ok: true, entry };
  }

  function renameCase(historyId, newTitle) {
    if (!currentEmail) return { ok: false };
    const clean = String(newTitle || '').trim();
    if (!clean) return { ok: false };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc || !Array.isArray(acc.history)) return { ok: false };
    const item = acc.history.find((h) => h.id === historyId);
    if (!item) return { ok: false };
    item.caseTitle = clean;
    saveStore(store);
    return { ok: true, entry: item };
  }

  function deleteCase(historyId) {
    if (!currentEmail) return { ok: false };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc || !Array.isArray(acc.history)) return { ok: false };
    acc.history = acc.history.filter((h) => h.id !== historyId);
    saveStore(store);
    return { ok: true };
  }

  function clearHistory() {
    if (!currentEmail) return { ok: false };
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc) return { ok: false };
    acc.history = [];
    saveStore(store);
    return { ok: true };
  }

  function exportAccountBackup() {
    if (!currentEmail) return null;
    const store = loadStore();
    const acc = store.accounts[currentEmail];
    if (!acc) return null;
    return {
      exportedAt: new Date().toISOString(),
      account: sanitizeUser(acc),
      history: acc.history || []
    };
  }

  global.CyberTraceAuth = {
    init,
    getCurrentUser,
    getDemoCredentials,
    getInitials,
    signUp,
    signIn,
    signOut,
    updateProfile,
    changePassword,
    getHistory,
    saveCase,
    renameCase,
    deleteCase,
    clearHistory,
    exportAccountBackup
  };
})(window);
