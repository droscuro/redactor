import {
  redactContent,
  detectFormat,
  buildNormalizedSet,
  isGlobalUnicastIPv6,
  VALUE_SIGNATURE_RULES
} from '../engine/index.js';
import { detectBrowserLang, getMessages } from './i18n.js';
import { SAMPLES } from './samples.js';
import { compileSuspiciousRegex, tokenizeHighlightLine, computeLineDiff } from './highlighter.js';

const STORAGE_KEY = 'homelab_redactor_v4_prefs';
const LEGACY_STORAGE_KEY = 'homelab_redactor_v3_prefs';
const MAX_SAFE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB

// Expose engine for DevTools inspection and automated verification
if (typeof window !== 'undefined') {
  window.__redactEngine = {
    redactContent,
    detectFormat,
    isGlobalUnicastIPv6,
    VALUE_SIGNATURE_RULES
  };
}

function initApp() {
  const el = (id) => document.getElementById(id);
  const inputArea = el('inputArea');
  const outputArea = el('outputArea');
  const highlightView = el('highlightView');
  const diffView = el('diffView');

  // Session-only secrets stay strictly in RAM and are NEVER written to localStorage or exported JSON
  const sessionHiddenTerms = new Set();

  let currentLang = detectBrowserLang();
  let currentTheme = 'dark';
  let currentView = 'plain'; // 'plain' | 'highlight' | 'diff'
  let lastInput = '';
  let lastResult = null;
  let lastSuggestedExt = '.txt';
  let loadedFileBaseName = 'redacted';
  let pendingFileToLoad = null;
  let lastModalTrigger = null;
  let renderedHighlightRef = null;
  let renderedDiffKey = '';
  let cachedDiffResultRef = null;
  let cachedDiffRows = null;

  function invalidateInspectorCache() {
    renderedHighlightRef = null;
    renderedDiffKey = '';
    cachedDiffResultRef = null;
    cachedDiffRows = null;
  }

  function msg() {
    return getMessages(currentLang);
  }

  function parseCommaList(str, minLen = 1) {
    return (str || '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length >= minLen);
  }

  function getOptions() {
    const persistentTerms = parseCommaList(el('customTerms').value, 2);
    const combined = new Map();
    for (const t of persistentTerms) {
      combined.set(t.toLowerCase(), { value: t, sessionOnly: false });
    }
    for (const s of sessionHiddenTerms) {
      if (!combined.has(s.toLowerCase())) {
        combined.set(s.toLowerCase(), { value: s, sessionOnly: true });
      }
    }
    const allCustomTerms = Array.from(combined.values()).sort((a, b) => b.value.length - a.value.length);

    return {
      formatMode: el('formatMode').value,
      keys: el('optKeys').checked,
      urls: el('optUrls').checked,
      tokens: el('optTokens').checked,
      emails: el('optEmails').checked,
      publicIps: el('optPublicIps').checked,
      correlated: el('optCorrelated').checked,
      sortJson: el('optSortJson').checked,
      allCustomTerms,
      protectedSet: buildNormalizedSet(parseCommaList(el('protectedFields').value, 1)),
      ignoredSet: new Set(parseCommaList(el('ignoredWords').value, 1).map((s) => s.toLowerCase()))
    };
  }

  /**
   * Builds the safe preferences payload for localStorage or JSON export.
   * Explicitly excludes RAM-only sessionHiddenTerms.
   */
  function buildPreferencesPayload() {
    return {
      schemaVersion: 1,
      lang: currentLang,
      theme: currentTheme,
      optKeys: el('optKeys').checked,
      optUrls: el('optUrls').checked,
      optTokens: el('optTokens').checked,
      optEmails: el('optEmails').checked,
      optPublicIps: el('optPublicIps').checked,
      optCorrelated: el('optCorrelated').checked,
      optSortJson: el('optSortJson').checked,
      customTerms: el('customTerms').value,
      protectedFields: el('protectedFields').value,
      ignoredWords: el('ignoredWords').value
    };
  }

  function applyPreferencesPayload(p) {
    if (!p || typeof p !== 'object') return false;
    if (p.lang === 'en' || p.lang === 'es') currentLang = p.lang;
    applyTheme(p.theme === 'light' ? 'light' : 'dark');
    if (typeof p.optKeys === 'boolean') el('optKeys').checked = p.optKeys;
    if (typeof p.optUrls === 'boolean') el('optUrls').checked = p.optUrls;
    if (typeof p.optTokens === 'boolean') el('optTokens').checked = p.optTokens;
    if (typeof p.optEmails === 'boolean') el('optEmails').checked = p.optEmails;
    if (typeof p.optPublicIps === 'boolean') el('optPublicIps').checked = p.optPublicIps;
    if (typeof p.optCorrelated === 'boolean') el('optCorrelated').checked = p.optCorrelated;
    if (typeof p.optSortJson === 'boolean') el('optSortJson').checked = p.optSortJson;
    if (typeof p.customTerms === 'string') el('customTerms').value = p.customTerms;
    if (typeof p.protectedFields === 'string') el('protectedFields').value = p.protectedFields;
    if (typeof p.ignoredWords === 'string') el('ignoredWords').value = p.ignoredWords;
    applyLanguage();
    return true;
  }

  function savePreferences() {
    if (!el('optPersistPrefs').checked) return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(buildPreferencesPayload()));
    } catch {
      // Ignore storage quota or file:// restrictions
    }
  }

  function applyTheme(theme) {
    currentTheme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = currentTheme;
    const m = msg();
    el('btnTheme').textContent = currentTheme === 'light' ? m.themeLight : m.themeDark;
    el('btnTheme').title = m.themeTitle;
  }

  function applyLanguage() {
    const m = msg();
    invalidateInspectorCache();
    document.documentElement.lang = currentLang;
    document.title = m.pageTitle;

    for (const node of document.querySelectorAll('[data-i18n]')) {
      const key = node.getAttribute('data-i18n');
      if (typeof m[key] === 'string') {
        node.textContent = m[key];
      }
    }
    for (const node of document.querySelectorAll('[data-i18n-placeholder]')) {
      const key = node.getAttribute('data-i18n-placeholder');
      if (typeof m[key] === 'string') {
        node.setAttribute('placeholder', m[key]);
      }
    }

    el('btnLang').textContent = m.langSwitch;
    el('btnLang').title = m.langSwitchTitle;
    el('btnTheme').textContent = currentTheme === 'light' ? m.themeLight : m.themeDark;
    el('btnTheme').title = m.themeTitle;
    el('splitter').title = m.splitterTitle;

    updateLineCount();
    updateSessionBadge();
    if (lastResult) {
      renderResultViews(lastResult);
    } else {
      el('outStats').textContent = m.unprocessed;
      el('pillFormat').textContent = m.pillFormat(m.formatLabels.empty);
      el('pillCount').textContent = m.pillRedactions(0);
      el('pillSuspicious').textContent = m.pillSuspicious(0);
      el('statusMsg').textContent = m.statusIdle;
      renderTable(el('auditBody'), [], m.auditEmpty);
      renderTable(el('suspiciousBody'), [], m.suspiciousEmpty);
      renderHighlightInspector(null);
      renderDiffInspector(null);
    }
  }

  function loadPreferences() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY) || localStorage.getItem(LEGACY_STORAGE_KEY);
      if (!raw) {
        applyTheme('dark');
        applyLanguage();
        return;
      }
      const parsed = JSON.parse(raw);
      applyPreferencesPayload(parsed);
    } catch {
      applyTheme('dark');
      applyLanguage();
    }
  }

  function updateLineCount() {
    const lines = inputArea.value ? inputArea.value.split(/\r?\n/).length : 0;
    el('inStats').textContent = msg().linesCount(lines);
  }

  function updateSessionBadge() {
    const badge = el('pillSessionHidden');
    const clearBtn = el('btnClearSessionTerms');
    if (sessionHiddenTerms.size > 0) {
      badge.textContent = msg().pillSessionHidden(sessionHiddenTerms.size);
      badge.className = 'pill warn';
      clearBtn.classList.remove('hidden');
    } else {
      badge.className = 'pill hidden';
      clearBtn.classList.add('hidden');
    }
  }

  function renderTable(tbody, rows, emptyText) {
    tbody.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 3;
      td.className = 'muted';
      td.textContent = emptyText;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const r of rows) frag.appendChild(r);
    tbody.appendChild(frag);
  }

  function appendHighlightedTokens(container, text, suspRe, suspiciousTip) {
    const tokens = tokenizeHighlightLine(text, suspRe);
    for (const tok of tokens) {
      if (tok.type === 'redacted') {
        const mark = document.createElement('mark');
        mark.className = 'hl-redacted';
        mark.textContent = tok.value;
        container.appendChild(mark);
      } else if (tok.type === 'suspicious') {
        const mark = document.createElement('mark');
        mark.className = 'hl-suspicious';
        mark.tabIndex = 0;
        mark.setAttribute('role', 'button');
        mark.textContent = tok.value;
        mark.title = suspiciousTip;
        container.appendChild(mark);
      } else {
        container.appendChild(document.createTextNode(tok.value));
      }
    }
  }

  function handleInspectorSuspiciousActivate(e) {
    const target = e.target && typeof e.target.closest === 'function'
      ? e.target.closest('mark.hl-suspicious')
      : null;
    if (!target || !target.textContent) return;
    if (e.type === 'keydown') {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      e.preventDefault();
    }
    sessionHiddenTerms.add(target.textContent);
    runRedaction();
  }

  highlightView.addEventListener('click', handleInspectorSuspiciousActivate);
  highlightView.addEventListener('keydown', handleInspectorSuspiciousActivate);
  diffView.addEventListener('click', handleInspectorSuspiciousActivate);
  diffView.addEventListener('keydown', handleInspectorSuspiciousActivate);

  function renderHighlightInspector(res) {
    if (res && renderedHighlightRef === res) return;
    renderedHighlightRef = res;
    highlightView.textContent = '';
    const m = msg();
    if (!res || !res.output) {
      const empty = document.createElement('div');
      empty.className = 'inspector-empty';
      empty.textContent = m.hlEmpty;
      highlightView.appendChild(empty);
      return;
    }

    const suspRe = compileSuspiciousRegex(res.suspicious.map((s) => s.rawValue));
    const suspiciousTip = m.hlSuspiciousTip;
    const lines = res.output.split(/\r?\n/);
    const frag = document.createDocumentFragment();

    for (let i = 0; i < lines.length; i++) {
      const row = document.createElement('div');
      row.className = 'code-line';

      const num = document.createElement('span');
      num.className = 'line-num';
      num.textContent = String(i + 1);

      const content = document.createElement('span');
      content.className = 'line-content';
      appendHighlightedTokens(content, lines[i], suspRe, suspiciousTip);

      row.append(num, content);
      frag.appendChild(row);
    }

    highlightView.appendChild(frag);
  }

  function renderDiffInspector(res) {
    const onlyChanged = el('optDiffOnlyChanged').checked;
    const nextDiffKey = res ? `${onlyChanged ? '1' : '0'}` : '';
    if (res && cachedDiffResultRef === res && renderedDiffKey === nextDiffKey) return;

    diffView.textContent = '';
    const m = msg();
    if (!res || !res.output) {
      renderedDiffKey = '';
      const empty = document.createElement('div');
      empty.className = 'inspector-empty';
      empty.textContent = m.diffEmpty;
      diffView.appendChild(empty);
      return;
    }

    if (cachedDiffResultRef !== res || !cachedDiffRows) {
      cachedDiffRows = computeLineDiff(lastInput, res.output);
      cachedDiffResultRef = res;
    }
    renderedDiffKey = nextDiffKey;
    const visibleRows = onlyChanged ? cachedDiffRows.filter((r) => r.type !== 'same') : cachedDiffRows;

    if (visibleRows.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'inspector-empty';
      empty.textContent = m.diffNoChanges;
      diffView.appendChild(empty);
      return;
    }

    const suspRe = compileSuspiciousRegex(res.suspicious.map((s) => s.rawValue));
    const suspiciousTip = m.hlSuspiciousTip;
    const frag = document.createDocumentFragment();

    for (const item of visibleRows) {
      const row = document.createElement('div');
      row.className = 'code-line' + (item.type === 'removed' ? ' diff-removed' : item.type === 'added' ? ' diff-added' : '');

      const num = document.createElement('span');
      num.className = 'line-num';
      num.textContent = String(item.lineNoOut || item.lineNoIn || '');

      const sign = document.createElement('span');
      sign.className = 'diff-sign';
      sign.textContent = item.type === 'removed' ? '-' : item.type === 'added' ? '+' : ' ';

      const content = document.createElement('span');
      content.className = 'line-content';
      if (item.type === 'added' || item.type === 'same') {
        appendHighlightedTokens(content, item.text, suspRe, suspiciousTip);
      } else {
        content.textContent = item.text;
      }

      row.append(num, sign, content);
      frag.appendChild(row);
    }

    diffView.appendChild(frag);
  }

  function setOutputView(mode) {
    currentView = mode;
    outputArea.classList.toggle('hidden', mode !== 'plain');
    highlightView.classList.toggle('hidden', mode !== 'highlight');
    diffView.classList.toggle('hidden', mode !== 'diff');
    el('diffFilterWrap').classList.toggle('hidden', mode !== 'diff');

    const map = {
      plain: el('btnViewPlain'),
      highlight: el('btnViewHighlight'),
      diff: el('btnViewDiff')
    };
    for (const [k, btn] of Object.entries(map)) {
      const active = k === mode;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    }

    if (mode === 'highlight') renderHighlightInspector(lastResult);
    if (mode === 'diff') renderDiffInspector(lastResult);
  }

  function renderResultViews(res) {
    const m = msg();
    const outLines = res.output ? res.output.split(/\r?\n/).length : 0;
    el('outStats').textContent = m.linesCount(outLines);

    const fmtLabel = m.formatLabels[res.formatCode] || res.detectedFormat;
    const pillFmt = el('pillFormat');
    pillFmt.textContent = m.pillFormat(fmtLabel);
    pillFmt.className = res.warnings.length ? 'pill warn' : 'pill ok';

    const pillCount = el('pillCount');
    pillCount.textContent = m.pillRedactions(res.audit.length);
    pillCount.className = res.audit.length ? 'pill ok' : 'pill';

    const pillSusp = el('pillSuspicious');
    pillSusp.textContent = m.pillSuspicious(res.suspicious.length);
    pillSusp.className = res.suspicious.length ? 'pill warn' : 'pill';

    updateSessionBadge();

    el('statusMsg').textContent = res.warnings.length
      ? res.warnings.join(' ')
      : (res.audit.length ? m.statusReady : m.statusNoneFound);

    const auditRows = res.audit.map((item) => {
      const tr = document.createElement('tr');
      const td1 = document.createElement('td');
      const code = document.createElement('code');
      code.textContent = item.location;
      td1.appendChild(code);
      const td2 = document.createElement('td');
      td2.textContent = item.rule;
      const td3 = document.createElement('td');
      td3.textContent = item.detail;
      tr.append(td1, td2, td3);
      return tr;
    });
    renderTable(el('auditBody'), auditRows, m.auditNone);

    const suspRows = res.suspicious.map((item) => {
      const tr = document.createElement('tr');
      const td1 = document.createElement('td');
      const code = document.createElement('code');
      code.textContent = item.location;
      td1.appendChild(code);
      const td2 = document.createElement('td');
      td2.textContent = item.reason;
      const td3 = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'small';
      btn.type = 'button';
      btn.textContent = m.btnHideSession;
      btn.addEventListener('click', () => {
        sessionHiddenTerms.add(item.rawValue);
        runRedaction();
      });
      td3.appendChild(btn);
      tr.append(td1, td2, td3);
      return tr;
    });
    renderTable(el('suspiciousBody'), suspRows, m.suspiciousNone);

    if (currentView === 'highlight') renderHighlightInspector(res);
    if (currentView === 'diff') renderDiffInspector(res);
  }

  function runRedaction() {
    savePreferences();
    invalidateInspectorCache();
    const opts = getOptions();
    lastInput = inputArea.value;
    const res = redactContent(lastInput, opts);
    lastResult = res;
    outputArea.value = res.output;
    lastSuggestedExt = res.suggestedExt || '.txt';
    renderResultViews(res);
  }

  function readTextFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      inputArea.value = text;
      const dotIdx = file.name.lastIndexOf('.');
      loadedFileBaseName = dotIdx > 0 ? file.name.slice(0, dotIdx) : file.name;
      el('inFileLabel').textContent = file.name;
      updateLineCount();
      runRedaction();
    };
    reader.onerror = () => {
      el('statusMsg').textContent = msg().statusReadError(file.name);
    };
    reader.readAsText(file, 'utf-8');
  }

  function inspectAndLoadFile(file, triggerEl = null) {
    if (!file) return;
    const m = msg();
    const warnings = [];
    if (file.size > MAX_SAFE_FILE_BYTES) {
      warnings.push(m.modalWarnSize((file.size / (1024 * 1024)).toFixed(2)));
    }

    const probeReader = new FileReader();
    probeReader.onload = () => {
      const buf = new Uint8Array(probeReader.result || new ArrayBuffer(0));
      const isUtf16Bom = buf.length >= 2 && (
        (buf[0] === 0xff && buf[1] === 0xfe) ||
        (buf[0] === 0xfe && buf[1] === 0xff)
      );
      let hasNull = false;
      if (isUtf16Bom) {
        for (let i = 2; i + 1 < buf.length; i += 2) {
          if (buf[i] === 0 && buf[i + 1] === 0) {
            hasNull = true;
            break;
          }
        }
      } else {
        for (let i = 0; i < buf.length; i++) {
          if (buf[i] === 0) {
            hasNull = true;
            break;
          }
        }
      }
      if (hasNull) {
        warnings.push(m.modalWarnBinary);
      }
      if (warnings.length > 0) {
        pendingFileToLoad = file;
        lastModalTrigger = triggerEl;
        el('modalFileName').textContent = file.name;
        const ul = el('modalWarnings');
        ul.textContent = '';
        for (const w of warnings) {
          const li = document.createElement('li');
          li.textContent = w;
          ul.appendChild(li);
        }
        el('fileModal').classList.remove('hidden');
        el('modalCancel').focus();
      } else {
        readTextFile(file);
      }
    };
    probeReader.readAsArrayBuffer(file.slice(0, 4096));
  }

  // Resizable panel divider (mouse + touch via Pointer Events; double-click resets 50/50)
  const splitter = el('splitter');
  const leftPane = el('leftPane');
  const rightPane = el('rightPane');
  const splitWrap = el('splitWrap');
  let isDraggingSplit = false;

  splitter.addEventListener('pointerdown', (e) => {
    isDraggingSplit = true;
    splitter.classList.add('dragging');
    if (splitter.setPointerCapture) splitter.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  splitter.addEventListener('dblclick', () => {
    leftPane.style.flex = '';
    rightPane.style.flex = '';
  });
  window.addEventListener('pointermove', (e) => {
    if (!isDraggingSplit) return;
    const rect = splitWrap.getBoundingClientRect();
    const minPx = 280;
    const offset = Math.max(minPx, Math.min(rect.width - minPx, e.clientX - rect.left));
    const pct = (offset / rect.width) * 100;
    leftPane.style.flex = `0 0 ${pct.toFixed(2)}%`;
    rightPane.style.flex = `1 1 ${(100 - pct).toFixed(2)}%`;
  });
  window.addEventListener('pointerup', () => {
    if (!isDraggingSplit) return;
    isDraggingSplit = false;
    splitter.classList.remove('dragging');
  });

  // Preference persistence listeners (toggle options automatically refresh active output)
  const autoRefreshIds = new Set([
    'optKeys',
    'optUrls',
    'optTokens',
    'optEmails',
    'optPublicIps',
    'optCorrelated',
    'optSortJson'
  ]);
  const prefControlIds = [
    ...autoRefreshIds,
    'customTerms',
    'protectedFields',
    'ignoredWords',
    'optPersistPrefs'
  ];
  for (const id of prefControlIds) {
    el(id).addEventListener('change', () => {
      if (id === 'optPersistPrefs' && !el('optPersistPrefs').checked) {
        try {
          localStorage.removeItem(STORAGE_KEY);
          localStorage.removeItem(LEGACY_STORAGE_KEY);
        } catch {
          // ignore
        }
      } else {
        savePreferences();
      }
      if (autoRefreshIds.has(id) && lastResult && inputArea.value.trim()) {
        runRedaction();
      }
    });
  }
  el('formatMode').addEventListener('change', () => {
    if (lastResult && inputArea.value.trim()) {
      runRedaction();
    }
  });

  el('btnTheme').addEventListener('click', () => {
    applyTheme(currentTheme === 'light' ? 'dark' : 'light');
    savePreferences();
  });

  el('btnLang').addEventListener('click', () => {
    currentLang = currentLang === 'en' ? 'es' : 'en';
    applyLanguage();
    savePreferences();
  });

  el('btnExportPrefs').addEventListener('click', () => {
    const json = JSON.stringify(buildPreferencesPayload(), null, 2);
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'homelab-redactor-prefs.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    el('statusMsg').textContent = msg().statusPrefsExported;
  });

  el('btnImportPrefs').addEventListener('click', () => el('prefsFileInput').click());
  el('prefsFileInput').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || ''));
        if (!applyPreferencesPayload(parsed)) {
          throw new Error('Invalid schema');
        }
        savePreferences();
        if (lastResult && inputArea.value.trim()) {
          runRedaction();
        }
        el('statusMsg').textContent = msg().statusPrefsImported;
      } catch {
        el('statusMsg').textContent = msg().statusPrefsInvalid;
      }
    };
    reader.readAsText(file, 'utf-8');
  });

  el('btnResetPrefs').addEventListener('click', () => {
    try {
      localStorage.removeItem(STORAGE_KEY);
      localStorage.removeItem(LEGACY_STORAGE_KEY);
    } catch {
      // ignore
    }
    el('formatMode').value = 'auto';
    el('optKeys').checked = true;
    el('optUrls').checked = true;
    el('optTokens').checked = true;
    el('optEmails').checked = false;
    el('optPublicIps').checked = false;
    el('optCorrelated').checked = false;
    el('optSortJson').checked = false;
    el('customTerms').value = '';
    el('protectedFields').value = '';
    el('ignoredWords').value = '';
    applyTheme('dark');
    if (lastResult && inputArea.value.trim()) {
      runRedaction();
    }
    el('statusMsg').textContent = msg().statusPrefsReset;
  });

  // Output view controls
  el('btnViewPlain').addEventListener('click', () => setOutputView('plain'));
  el('btnViewHighlight').addEventListener('click', () => setOutputView('highlight'));
  el('btnViewDiff').addEventListener('click', () => setOutputView('diff'));
  el('optDiffOnlyChanged').addEventListener('change', () => {
    if (currentView === 'diff') renderDiffInspector(lastResult);
  });

  inputArea.addEventListener('input', () => {
    updateLineCount();
    if (lastResult && inputArea.value !== lastInput) {
      el('statusMsg').textContent = msg().statusModified;
    }
  });
  inputArea.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      runRedaction();
    }
  });
  el('btnRedact').addEventListener('click', runRedaction);

  el('btnCopy').addEventListener('click', async () => {
    if (!outputArea.value) return;
    try {
      await navigator.clipboard.writeText(outputArea.value);
      el('statusMsg').textContent = msg().statusCopied;
    } catch {
      const wasHidden = outputArea.classList.contains('hidden');
      if (wasHidden) outputArea.classList.remove('hidden');
      outputArea.select();
      document.execCommand('copy');
      if (wasHidden) outputArea.classList.add('hidden');
      el('statusMsg').textContent = msg().statusCopiedFallback;
    }
  });

  el('btnSave').addEventListener('click', () => {
    if (!outputArea.value) return;
    const blob = new Blob([outputArea.value], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${loadedFileBaseName}-redacted${lastSuggestedExt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    el('statusMsg').textContent = msg().statusSaved(a.download);
  });

  el('btnClear').addEventListener('click', () => {
    inputArea.value = '';
    outputArea.value = '';
    lastInput = '';
    lastResult = null;
    invalidateInspectorCache();
    loadedFileBaseName = 'redacted';
    el('inFileLabel').textContent = '';
    sessionHiddenTerms.clear();
    updateLineCount();
    updateSessionBadge();
    const m = msg();
    el('outStats').textContent = m.unprocessed;
    el('pillFormat').textContent = m.pillFormat(m.formatLabels.empty);
    el('pillFormat').className = 'pill';
    el('pillCount').textContent = m.pillRedactions(0);
    el('pillCount').className = 'pill';
    el('pillSuspicious').textContent = m.pillSuspicious(0);
    el('pillSuspicious').className = 'pill';
    el('statusMsg').textContent = m.statusCleared;
    renderTable(el('auditBody'), [], m.auditEmpty);
    renderTable(el('suspiciousBody'), [], m.suspiciousEmpty);
    renderHighlightInspector(null);
    renderDiffInspector(null);
  });

  el('btnClearSessionTerms').addEventListener('click', () => {
    sessionHiddenTerms.clear();
    updateSessionBadge();
    if (inputArea.value.trim()) runRedaction();
  });

  el('btnUpload').addEventListener('click', () => el('fileInput').click());
  el('fileInput').addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    if (f) inspectAndLoadFile(f, el('btnUpload'));
    e.target.value = '';
  });

  const dropTarget = el('dropTarget');
  for (const evName of ['dragenter', 'dragover']) {
    dropTarget.addEventListener(evName, (e) => {
      e.preventDefault();
      dropTarget.classList.add('drag-over');
    });
  }
  dropTarget.addEventListener('dragleave', (e) => {
    e.preventDefault();
    if (e.relatedTarget && dropTarget.contains(e.relatedTarget)) return;
    dropTarget.classList.remove('drag-over');
  });
  dropTarget.addEventListener('drop', (e) => {
    e.preventDefault();
    dropTarget.classList.remove('drag-over');
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) inspectAndLoadFile(f, inputArea);
  });

  function closeFileModal() {
    const restoreEl = lastModalTrigger;
    pendingFileToLoad = null;
    lastModalTrigger = null;
    el('fileModal').classList.add('hidden');
    if (restoreEl && typeof restoreEl.focus === 'function') {
      restoreEl.focus();
    }
  }

  el('modalCancel').addEventListener('click', closeFileModal);
  el('fileModal').addEventListener('click', (e) => {
    if (e.target === el('fileModal')) closeFileModal();
  });
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !el('fileModal').classList.contains('hidden')) {
      closeFileModal();
    }
  });
  el('modalConfirm').addEventListener('click', () => {
    const f = pendingFileToLoad;
    closeFileModal();
    if (f) readTextFile(f);
  });

  function loadSample(sampleKey) {
    const sample = SAMPLES[sampleKey];
    if (!sample) return;
    loadedFileBaseName = sample.baseName;
    el('inFileLabel').textContent = '';
    inputArea.value = sample.content;
    updateLineCount();
    runRedaction();
  }

  el('btnSampleJson').addEventListener('click', () => loadSample('json'));
  el('btnSampleYaml').addEventListener('click', () => loadSample('yaml'));
  el('btnSampleEnv').addEventListener('click', () => loadSample('env'));
  el('btnSampleXml').addEventListener('click', () => loadSample('xml'));
  el('btnSampleHttp').addEventListener('click', () => loadSample('http'));

  loadPreferences();
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initApp);
  } else {
    initApp();
  }
}
