/* CyberWatch — SOC dashboard logic (classic script, no modules or external deps) */
(function () {
  'use strict';

  var CACHE_KEY = 'cyberwatch.threats.v1';
  var TOPIC_KEY = 'cyberwatch.ntfy.topic';
  var PAGE_SIZE = 24;
  var DAY_MS = 86400000;

  var el = function (id) { return document.getElementById(id); };
  var esc = function (value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  };
  var isRansomware = function (v) {
    return String(v && v.knownRansomwareCampaignUse || '').trim().toLowerCase() === 'known';
  };
  var vendorOf = function (v) { return v && v.vendorProject ? v.vendorProject : 'Unknown'; };
  var productOf = function (v) { return v && v.product ? v.product : 'Unspecified product'; };

  function formatDate(iso) {
    if (!iso) return '--';
    var d = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' });
  }

  function formatTimestamp(iso) {
    if (!iso) return '--';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('en-GB', {
      day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
      hour12: false, timeZone: 'UTC'
    }) + ' UTC';
  }

  function relativeTime(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    var mins = Math.round((Date.now() - d.getTime()) / 60000);
    if (mins < 2) return 'just now';
    if (mins < 60) return mins + ' min ago';
    var hours = Math.round(mins / 60);
    if (hours < 24) return hours + ' hour' + (hours === 1 ? '' : 's') + ' ago';
    var days = Math.round(hours / 24);
    return days + ' day' + (days === 1 ? '' : 's') + ' ago';
  }

  function todayIso() { return new Date().toISOString().slice(0, 10); }

  function dueClass(dueDate) {
    if (!dueDate) return '';
    var diff = (Date.parse(dueDate + 'T00:00:00Z') - Date.parse(todayIso() + 'T00:00:00Z')) / DAY_MS;
    if (diff < 0) return 'due-overdue';
    if (diff <= 14) return 'due-soon';
    return '';
  }

  var state = {
    data: null,
    all: [],
    filtered: [],
    shown: PAGE_SIZE,
    cached: false,
    cachedAt: null,
    filters: { q: '', vendor: 'all', ransomware: 'all', sort: 'newest' }
  };

  /* ---------- Data loading: injected JS -> localStorage fallback ---------- */
  function saveCache(data) {
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify({ data: data, cachedAt: new Date().toISOString() }));
    } catch (err) { /* storage may be blocked in private mode */ }
  }

  function loadData() {
    var injected = window.CYBERWATCH_DATA;
    if (injected && Array.isArray(injected.vulnerabilities)) {
      saveCache(injected);
      return { data: injected, cached: false, cachedAt: new Date().toISOString() };
    }
    try {
      var raw = localStorage.getItem(CACHE_KEY);
      if (raw) {
        var parsed = JSON.parse(raw);
        if (parsed && parsed.data && Array.isArray(parsed.data.vulnerabilities)) {
          return { data: parsed.data, cached: true, cachedAt: parsed.cachedAt };
        }
      }
    } catch (err) { /* ignore corrupt cache */ }
    return null;
  }

  /* ---------- KPIs & charts ---------- */
  function renderKpis(view) {
    var all = state.all;
    var total = all.length;
    var cutoff = Date.now() - 30 * DAY_MS;
    var recent = 0;
    var ransomware = 0;
    all.forEach(function (v) {
      if (isRansomware(v)) ransomware += 1;
      if (v.dateAdded && !isNaN(Date.parse(v.dateAdded)) && Date.parse(v.dateAdded) >= cutoff) recent += 1;
    });

    el('kpi-total').textContent = total.toLocaleString();
    el('kpi-recent').textContent = recent.toLocaleString();
    el('kpi-ransomware').textContent = ransomware.toLocaleString();

    var lastScan = state.data.last_scan || state.data.generated_at || '';
    el('kpi-scan').textContent = lastScan ? formatTimestamp(lastScan) : '--';
    el('kpi-scan-relative').textContent = lastScan
      ? 'Last checked ' + relativeTime(lastScan) + ' · every 6 hours'
      : 'GitHub Actions · every 6 hours';

    el('meta-catalog').textContent = state.data.catalog_version || 'latest';
    el('meta-cache').textContent = view.cached
      ? 'Cached locally' + (view.cachedAt ? ' (' + formatTimestamp(view.cachedAt) + ')' : '')
      : (state.cachedAt ? 'Snapshot ' + formatTimestamp(state.cachedAt) : 'Live data');
  }

  function renderVendorChart() {
    var counts = Object.create(null);
    state.all.forEach(function (v) {
      var name = vendorOf(v);
      counts[name] = (counts[name] || 0) + 1;
    });
    var top = Object.keys(counts).map(function (name) {
      return { name: name, count: counts[name] };
    }).sort(function (a, b) { return b.count - a.count || a.name.localeCompare(b.name); }).slice(0, 8);
    var max = top.length ? top[0].count : 1;
    var total = state.all.length || 1;
    var container = el('vendor-chart');
    container.innerHTML = top.map(function (item) {
      var pct = (item.count / max * 100).toFixed(1);
      var share = (item.count / total * 100).toFixed(1);
      var active = state.filters.vendor === item.name ? ' active' : '';
      return '<button type="button" class="vendor-row' + active + '" data-vendor="' + esc(item.name) + '" title="Filter by ' + esc(item.name) + '">' +
        '<span class="vendor-name">' + esc(item.name) + '</span>' +
        '<span class="vendor-track"><span class="vendor-bar" style="width:' + pct + '%"></span></span>' +
        '<span class="vendor-metrics"><strong>' + item.count + '</strong> · ' + share + '%</span>' +
        '</button>';
    }).join('');
    container.querySelectorAll('.vendor-row').forEach(function (btn) {
      btn.addEventListener('click', function () {
        setVendorFilter(btn.getAttribute('data-vendor'));
      });
    });
  }

  function renderClassificationChart() {
    var total = state.all.length;
    var known = state.all.filter(isRansomware).length;
    var other = total - known;
    var pct = total ? (known / total * 100) : 0;
    el('ransomware-donut').style.background =
      'conic-gradient(var(--red) 0 ' + pct.toFixed(2) + '%, var(--cyan) ' + pct.toFixed(2) + '% 100%)';
    el('donut-pct').textContent = pct.toFixed(1) + '%';
    el('legend-ransomware-count').textContent = known.toLocaleString() + ' CVEs · ' + pct.toFixed(1) + '%';
    el('legend-other-count').textContent = other.toLocaleString() + ' CVEs · ' + (total ? (100 - pct).toFixed(1) : '0.0') + '%';
    el('legend-ransomware').classList.toggle('active', state.filters.ransomware === 'known');
    el('legend-other').classList.toggle('active', state.filters.ransomware === 'other');
  }

  function populateVendorSelect() {
    var names = Object.create(null);
    state.all.forEach(function (v) { names[vendorOf(v)] = true; });
    var select = el('vendor-filter');
    var current = state.filters.vendor;
    select.innerHTML = '<option value="all">All vendors</option>' + Object.keys(names)
      .sort(function (a, b) { return a.localeCompare(b); })
      .map(function (name) {
        return '<option value="' + esc(name) + '"' + (name === current ? ' selected' : '') + '>' + esc(name) + '</option>';
      }).join('');
  }

  /* ---------- Filtering & feed ---------- */
  function setVendorFilter(vendor) {
    state.filters.vendor = state.filters.vendor === vendor ? 'all' : vendor;
    el('vendor-filter').value = state.filters.vendor;
    renderVendorChart();
    applyFilters();
    if (state.filters.vendor !== 'all') {
      el('threat-feed').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  function setRansomwareFilter(value) {
    state.filters.ransomware = state.filters.ransomware === value ? 'all' : value;
    el('ransomware-filter').value = state.filters.ransomware;
    renderClassificationChart();
    applyFilters();
  }

  function applyFilters() {
    var q = state.filters.q.trim().toLowerCase();
    var list = state.all.filter(function (v) {
      if (state.filters.vendor !== 'all' && vendorOf(v) !== state.filters.vendor) return false;
      if (state.filters.ransomware === 'known' && !isRansomware(v)) return false;
      if (state.filters.ransomware === 'other' && isRansomware(v)) return false;
      if (q) {
        var hay = [v.cveID, v.vendorProject, v.product, v.vulnerabilityName,
          v.shortDescription, v.requiredAction, Array.isArray(v.cwes) ? v.cwes.join(' ') : '']
          .join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    var sort = state.filters.sort;
    list.sort(function (a, b) {
      if (sort === 'due-soon') return (a.dueDate || '9999-99-99').localeCompare(b.dueDate || '9999-99-99');
      if (sort === 'due-late') return (b.dueDate || '').localeCompare(a.dueDate || '');
      if (sort === 'vendor') {
        return vendorOf(a).localeCompare(vendorOf(b)) ||
          productOf(a).localeCompare(productOf(b)) ||
          (b.dateAdded || '').localeCompare(a.dateAdded || '');
      }
      return (b.dateAdded || '').localeCompare(a.dateAdded || '') ||
        (a.cveID || '').localeCompare(b.cveID || '');
    });

    state.filtered = list;
    state.shown = PAGE_SIZE;
    renderFeed();
  }

  function cardHtml(v) {
    var cve = v.cveID || 'CVE-UNKNOWN';
    var ransomware = isRansomware(v);
    var nvd = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(cve);
    var dueCls = dueClass(v.dueDate);
    return '<article class="threat-card' + (ransomware ? ' ransomware' : '') + '">' +
      '<div class="card-top">' +
        '<span class="cve-badge">' + esc(cve) + '</span>' +
        (ransomware ? '<span class="ransom-badge">RANSOMWARE-LINKED</span>' : '') +
      '</div>' +
      '<h3 class="threat-title">' + esc(v.vulnerabilityName || 'Unnamed vulnerability') + '</h3>' +
      '<div class="vendor-line"><strong>' + esc(vendorOf(v)) + '</strong> &middot; ' + esc(productOf(v)) + '</div>' +
      (v.shortDescription ? '<p class="threat-desc">' + esc(v.shortDescription) + '</p>' : '') +
      '<div class="action-box">' +
        '<span class="action-label">Required Action</span>' +
        '<p class="action-text">' + esc(v.requiredAction || 'Apply vendor mitigations per CISA guidance.') + '</p>' +
      '</div>' +
      '<div class="card-meta">' +
        '<div class="meta-dates">' +
          '<div class="meta-item"><small>Date Added</small><span>' + esc(formatDate(v.dateAdded)) + '</span></div>' +
          '<div class="meta-item"><small>Due Date</small><span class="' + dueCls + '">' + esc(formatDate(v.dueDate)) + (dueCls === 'due-overdue' ? ' · OVERDUE' : '') + '</span></div>' +
        '</div>' +
        '<a class="nvd-link" href="' + esc(nvd) + '" target="_blank" rel="noopener noreferrer">NVD Details &#8599;</a>' +
      '</div>' +
    '</article>';
  }

  function renderFeed() {
    var list = state.filtered;
    var slice = list.slice(0, state.shown);
    el('threat-list').innerHTML = slice.map(cardHtml).join('');
    el('result-count').textContent = 'Showing ' + slice.length + ' of ' + list.length.toLocaleString() + ' CVEs';
    el('empty-state').hidden = list.length !== 0;
    el('load-more').hidden = slice.length >= list.length;
    if (!el('load-more').hidden) {
      el('load-more').textContent = 'Load more threats (' + (list.length - slice.length).toLocaleString() + ' remaining)';
    }
  }

  function resetFilters() {
    state.filters = { q: '', vendor: 'all', ransomware: 'all', sort: 'newest' };
    el('search-input').value = '';
    el('vendor-filter').value = 'all';
    el('ransomware-filter').value = 'all';
    el('sort-filter').value = 'newest';
    renderVendorChart();
    renderClassificationChart();
    applyFilters();
  }

  /* ---------- Connection status + offline handling ---------- */
  var submitting = false;

  function setNtfyMessage(msg, kind) {
    var node = el('ntfy-status');
    node.textContent = msg;
    node.className = 'ntfy-status' + (kind ? ' ' + kind : '');
  }

  function updateConnectionUI() {
    var offline = !navigator.onLine;
    var badge = el('connection-status');
    badge.className = 'status-badge ' + (offline ? 'status-offline' : 'status-online');
    el('connection-label').textContent = offline ? 'Offline Mode (Cached Data)' : 'Online';
    el('ntfy-submit').disabled = offline || submitting;
    if (offline) {
      setNtfyMessage("You're offline — showing cached threat data. Reconnect to send a test alert.", 'warn');
    } else if (!submitting) {
      setNtfyMessage('Use a long, random topic name so only you can subscribe to your alerts.');
    }
  }

  function cleanTopic(raw) {
    return String(raw || '').trim()
      .replace(/^https?:\/\/ntfy\.sh\//i, '')
      .replace(/^ntfy\.sh\//i, '')
      .replace(/^\/+|\/+$/g, '');
  }

  function validTopic(topic) {
    if (!/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(topic)) return false;
    return topic.split('/').every(function (part) { return part !== '.' && part !== '..'; });
  }

  function sendTestAlert(event) {
    event.preventDefault();
    if (!navigator.onLine) {
      updateConnectionUI();
      return;
    }
    var topic = cleanTopic(el('ntfy-topic').value);
    if (!validTopic(topic)) {
      setNtfyMessage('Enter a valid ntfy topic (letters, numbers, underscores, hyphens, dots, optional /path).', 'err');
      el('ntfy-topic').focus();
      return;
    }
    try { localStorage.setItem(TOPIC_KEY, topic); } catch (err) { /* optional */ }

    submitting = true;
    el('ntfy-submit').disabled = true;
    el('ntfy-submit').textContent = 'Sending...';
    setNtfyMessage('Sending test alert to ntfy.sh/' + topic + ' ...');

    var body = [
      '*CyberWatch test alert — push notifications are working!*',
      '',
      '*Sample CVE:* CVE-2026-0001',
      '*Vendor / Product:* CyberWatch / Threat Radar',
      '*Known Ransomware Use:* YES — sample high-priority alert',
      '*NVD Details:* https://nvd.nist.gov/vuln/detail/CVE-2026-0001'
    ].join('\n');

    // ntfy.sh accepts title/priority/tags as query parameters, avoiding custom
    // headers that would trigger a browser CORS preflight. mode: 'no-cors' sends
    // a simple request and yields an opaque response (status 0), so reaching .then
    // means the notification was sent without being blocked.
    var url = 'https://ntfy.sh/' + encodeURI(topic) +
      '?title=' + encodeURIComponent('CyberWatch TEST: Push Alerts Working') +
      '&priority=high' +
      '&tags=' + encodeURIComponent('white_check_mark,shield');

    fetch(url, {
      method: 'POST',
      mode: 'no-cors',
      body: body
    }).then(function () {
      setNtfyMessage('Test alert sent to ntfy.sh/' + topic + ' — check your ntfy app now.', 'ok');
    }).catch(function (err) {
      setNtfyMessage('Could not send alert: ' + err.message + '. Check your connection and topic.', 'err');
    }).then(function () {
      submitting = false;
      el('ntfy-submit').textContent = 'Send Test Alert';
      el('ntfy-submit').disabled = !navigator.onLine;
    });
  }

  /* ---------- Wiring ---------- */
  function bindEvents() {
    el('search-input').addEventListener('input', function (e) {
      state.filters.q = e.target.value;
      applyFilters();
    });
    el('vendor-filter').addEventListener('change', function (e) {
      state.filters.vendor = e.target.value;
      renderVendorChart();
      applyFilters();
    });
    el('ransomware-filter').addEventListener('change', function (e) {
      state.filters.ransomware = e.target.value;
      renderClassificationChart();
      applyFilters();
    });
    el('sort-filter').addEventListener('change', function (e) {
      state.filters.sort = e.target.value;
      applyFilters();
    });
    el('reset-filters').addEventListener('click', resetFilters);
    el('empty-reset').addEventListener('click', resetFilters);
    el('load-more').addEventListener('click', function () {
      state.shown += PAGE_SIZE;
      renderFeed();
    });
    el('ransomware-donut').addEventListener('click', function () { setRansomwareFilter('known'); });
    el('ransomware-donut').addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setRansomwareFilter('known'); }
    });
    el('legend-ransomware').addEventListener('click', function () { setRansomwareFilter('known'); });
    el('legend-other').addEventListener('click', function () { setRansomwareFilter('other'); });
    el('ntfy-form').addEventListener('submit', sendTestAlert);
    window.addEventListener('online', updateConnectionUI);
    window.addEventListener('offline', updateConnectionUI);
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    var secure = location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';
    if (!secure) return; // file:// cannot register service workers
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('./sw.js').catch(function (err) {
        console.warn('CyberWatch service worker registration failed:', err);
      });
    });
  }

  function init() {
    bindEvents();
    updateConnectionUI();
    registerServiceWorker();
    try {
      var savedTopic = localStorage.getItem(TOPIC_KEY);
      if (savedTopic) el('ntfy-topic').value = savedTopic;
    } catch (err) { /* optional */ }

    var view = loadData();
    if (!view) {
      el('threat-list').innerHTML = '<div class="empty-state" style="grid-column:1/-1">Threat data could not be loaded. Connect to the internet once or run <code>python scripts/monitor.py</code> to populate <code>data/threats-data.js</code>.</div>';
      el('result-count').textContent = 'No data';
      return;
    }
    state.data = view.data;
    state.all = view.data.vulnerabilities || [];
    state.cached = view.cached;
    state.cachedAt = view.cachedAt;

    renderKpis(view);
    populateVendorSelect();
    renderVendorChart();
    renderClassificationChart();
    applyFilters();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
