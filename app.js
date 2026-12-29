/* ==========================================================================
   TIFA – Threat Intelligence Feed Aggregator
   Core Application, Shared Layout & Hash Router
   ========================================================================== */

(function () {
  'use strict';

  const DATA = window.TIFA_DATA;
  const SESSION_KEY = 'tifa_proto_user';
  let memoryUser = null;

  const OVERVIEW_STATE = {
    period: 'Last 90 days',
    source: 'All',
    type: 'All',
    selectedCveId: DATA.vulnerabilities[0].id
  };

  /* Max age in days since publication; 'All dates' has no limit */
  const OVERVIEW_PERIOD_DAYS = {
    'Last 7 days': 7,
    'Last 30 days': 30,
    'Last 90 days': 90
  };

  const SEARCH_STATE = {
    query: '',
    lastUrlQuery: null,
    source: 'All',
    type: 'All',
    severity: 'All',
    dateFrom: '',
    dateTo: '',
    scoreMin: '',
    scoreMax: '',
    selectedKeys: {}
  };

  const RECORD_UI_STATE = {};

  const FEEDS_STATE = {
    activeTab: 'health',
    reviewedIds: {}
  };

  const ADMIN_STATE = {
    activeTab: 'sources',
    editingFeedId: null,
    editUrl: '',
    editAccessMethod: '',
    editSchedule: '',
    feedError: '',
    roleError: '',
    auditUser: 'All',
    auditAction: '',
    auditDate: ''
  };

  function getRecordUiState(recordId) {
    if (!RECORD_UI_STATE[recordId]) {
      RECORD_UI_STATE[recordId] = {
        investigating: false,
        noteError: '',
        notes: [
          {
            author: 'analyst01',
            timestamp: '2026-12-08 09:15',
            text: 'Sample note: Checked perimeter exposure inventory; awaiting patch window confirmation.'
          }
        ]
      };
    }
    return RECORD_UI_STATE[recordId];
  }

  let toastTimer = null;

  /* ------------------------------------------------------------------------
     Session Helpers (file:// safe)
     ------------------------------------------------------------------------ */
  function getCurrentUser() {
    if (memoryUser) return memoryUser;
    try {
      const raw = window.sessionStorage.getItem(SESSION_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && DATA.users[parsed.username]) {
          memoryUser = DATA.users[parsed.username];
          return memoryUser;
        }
      }
    } catch (_) {
      /* Ignore storage errors under strict file:// policies */
    }
    return null;
  }

  function setCurrentUser(user) {
    memoryUser = user;
    try {
      if (user) {
        window.sessionStorage.setItem(SESSION_KEY, JSON.stringify({ username: user.username }));
      } else {
        window.sessionStorage.removeItem(SESSION_KEY);
      }
    } catch (_) {
      /* Ignore storage errors */
    }
  }

  /* ------------------------------------------------------------------------
     Formatting & Security Helpers
     ------------------------------------------------------------------------ */
  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function defangText(value) {
    return String(value == null ? '' : value)
      .replace(/https?:\/\/([^/\s]+)/gi, function (match, host) {
        var proto = /^https:/i.test(match) ? 'hxxps://' : 'hxxp://';
        var defangedHost = host.split('[.]').map(function (seg) {
          return seg.replace(/\./g, '[.]');
        }).join('[.]');
        return proto + defangedHost;
      })
      .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1[.]$2[.]$3[.]$4');
  }

  function getPriorityBand(score) {
    const num = Number(score);
    if (num >= 70) {
      return { label: 'High', className: 'badge-high' };
    }
    if (num >= 40) {
      return { label: 'Medium', className: 'badge-medium' };
    }
    return { label: 'Low', className: 'badge-low' };
  }

  function getFeedStatusClass(status) {
    switch (String(status).toLowerCase()) {
      case 'ok':
        return 'status-ok';
      case 'outdated':
        return 'status-outdated';
      case 'failed':
        return 'status-failed';
      case 'blocked':
      default:
        return 'status-blocked';
    }
  }

  /* ------------------------------------------------------------------------
     Hash Router Parsing
     ------------------------------------------------------------------------ */
  function parseHash() {
    const rawHash = window.location.hash || '';
    const cleaned = rawHash.replace(/^#/, '');
    const [pathPart, queryPart] = cleaned.split('?');
    const path = pathPart || '/';
    const params = {};

    if (queryPart) {
      queryPart.split('&').forEach(function (pair) {
        if (!pair) return;
        const eqIdx = pair.indexOf('=');
        const key = eqIdx >= 0 ? decodeURIComponent(pair.slice(0, eqIdx)) : decodeURIComponent(pair);
        const val = eqIdx >= 0 ? decodeURIComponent(pair.slice(eqIdx + 1)) : '';
        params[key] = val;
      });
    }

    return { path: path, params: params };
  }

  function navigate(hash) {
    if (window.location.hash === hash) {
      render();
    } else {
      window.location.hash = hash;
    }
  }

  /* ------------------------------------------------------------------------
     Shared Layout Components
     ------------------------------------------------------------------------ */
  function renderFooter() {
    return (
      '<footer class="app-footer">' +
        '<span>' + escapeHtml(DATA.footerText) + '</span>' +
        '<span class="muted">Scoring model ' + escapeHtml(DATA.scoringModel.modelVersion) + '</span>' +
      '</footer>'
    );
  }

  function renderShell(user, activeNavId, globalSearchQuery, contentHtml) {
    const visibleNav = DATA.navItems.filter(function (item) {
      return !item.adminOnly || user.isAdmin;
    });

    const navHtml = visibleNav
      .map(function (item) {
        const isActive = item.id === activeNavId;
        return (
          '<li>' +
            '<a href="' + item.hash + '" class="nav-link' + (isActive ? ' active' : '') + '">' +
              '<span>' + escapeHtml(item.label) + '</span>' +
            '</a>' +
          '</li>'
        );
      })
      .join('');

    return (
      '<div class="shell">' +
        '<header class="topbar">' +
          '<div class="topbar-left">' +
            '<a href="#/overview" class="brand">' +
              '<span class="brand-mark">' + escapeHtml(DATA.appName) + '</span>' +
              '<span class="brand-sub">' + escapeHtml(DATA.appFullTitle) + '</span>' +
            '</a>' +
          '</div>' +

          '<form id="global-search-form" class="global-search" role="search">' +
            '<input ' +
              'id="global-search-input" ' +
              'class="global-search-input" ' +
              'type="text" ' +
              'placeholder="Search CVEs, IPs, domains, hashes..." ' +
              'value="' + escapeHtml(globalSearchQuery || '') + '" ' +
              'aria-label="Global threat search" ' +
            '/>' +
            '<button type="submit" class="btn">Search</button>' +
          '</form>' +

          '<div class="topbar-right">' +
            '<span class="user-pill">' +
              escapeHtml(user.username) + ' (' + escapeHtml(user.role) + ')' +
            '</span>' +
            '<button id="logout-btn" type="button" class="btn btn-ghost">Logout</button>' +
          '</div>' +
        '</header>' +

        '<div class="shell-body">' +
          '<aside class="sidebar" aria-label="Primary navigation">' +
            '<div class="sidebar-inner">' +
              '<div>' +
                '<div class="nav-section-label">Navigation</div>' +
                '<ul class="nav-list">' + navHtml + '</ul>' +
              '</div>' +
              '<div class="sidebar-meta">' +
                '<div>Role: <strong>' + escapeHtml(user.role) + '</strong></div>' +
                '<div>Priority: High 70-100 · Med 40-69 · Low 0-39</div>' +
              '</div>' +
            '</div>' +
          '</aside>' +

          '<div class="main-column">' +
            '<main class="main-content">' + contentHtml + '</main>' +
            renderFooter() +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  /* ------------------------------------------------------------------------
     Screen Views (Login + shared page helpers)
     ------------------------------------------------------------------------ */
  function renderLoginScreen(errorMessage, enteredUsername) {
    return (
      '<div class="login-shell">' +
        '<div class="login-stage">' +
          '<section class="login-card" aria-label="Sign in">' +
            '<div class="login-header">' +
              '<h1 class="login-title">' + escapeHtml(DATA.appName) + '</h1>' +
              '<p class="login-subtitle">' + escapeHtml(DATA.appFullTitle) + '</p>' +
            '</div>' +

            '<form id="login-form" class="login-form" novalidate>' +
              '<div class="field-group">' +
                '<label class="field-label" for="login-username">Username</label>' +
                '<input ' +
                  'id="login-username" ' +
                  'class="input" ' +
                  'type="text" ' +
                  'autocomplete="off" ' +
                  'placeholder="Enter username" ' +
                  'value="' + escapeHtml(enteredUsername || '') + '" ' +
                '/>' +
              '</div>' +
              '<div class="field-group">' +
                '<label class="field-label" for="login-password">Password</label>' +
                '<input id="login-password" class="input" type="password" placeholder="Enter password" />' +
              '</div>' +

              '<div id="login-error-area" class="login-error-area" role="alert" aria-live="polite">' +
                (errorMessage ? '<div class="error-banner">' + escapeHtml(errorMessage) + '</div>' : '') +
              '</div>' +

              '<button type="submit" class="btn btn-primary" style="width:100%;">Log In</button>' +
            '</form>' +

            '<p class="login-security-note">Authorised users only. Session expires after inactivity.</p>' +
          '</section>' +

          '<p class="login-outside-hint">Use <span class="mono">analyst01</span> (Analyst) or <span class="mono">admin01</span> (Administrator).</p>' +
        '</div>' +
        renderFooter() +
      '</div>'
    );
  }

  function renderSimplePage(title, subtitle, routeHash, extraHtml) {
    return (
      '<div class="page-header">' +
        '<div>' +
          '<h1 class="page-title">' + escapeHtml(title) + '</h1>' +
          '<p class="page-subtitle">' + escapeHtml(subtitle) + '</p>' +
        '</div>' +
        '<span class="badge badge-neutral mono">' + escapeHtml(routeHash) + '</span>' +
      '</div>' +
      (extraHtml || '')
    );
  }

  function getEffectiveFeedDisplay(feed) {
    if (feed.enabled === false) {
      return {
        status: 'Blocked',
        failureInfo: 'Disabled by administrator',
        note: 'Disabled by administrator'
      };
    }
    return {
      status: feed.status,
      failureInfo: feed.failureInfo || '—',
      note: feed.note || ''
    };
  }

  function formatWhyScoreSentence(vuln) {
    const c = vuln.factorContributions;
    const kevText = vuln.kev ? 'Listed in CISA KEV' : 'Not listed in CISA KEV';
    return (
      'Priority ' + vuln.score + ' (' + vuln.priority + '). ' +
      'CVSS ' + vuln.cvss.toFixed(1) + ' contributes ' + c.cvss.toFixed(1) + ' points. ' +
      'EPSS ' + vuln.epss.toFixed(2) + ' contributes ' + c.epss.toFixed(1) + ' points. ' +
      kevText + ': ' + c.kev.toFixed(1) + ' points. ' +
      'Recency (' + vuln.ageDays + ' days old): ' + c.recency.toFixed(1) + ' points. ' +
      'NVD status ' + vuln.nvdStatus + ': ' + c.evidence.toFixed(1) + ' points.'
    );
  }

  function getFilteredOverviewVulnerabilities() {
    if (OVERVIEW_STATE.type === 'Indicator') {
      return [];
    }
    const maxAgeDays = OVERVIEW_PERIOD_DAYS[OVERVIEW_STATE.period];
    return DATA.vulnerabilities.filter(function (v) {
      /* Date period uses the published date (ageDays since publication), not lastSeen */
      if (maxAgeDays !== undefined && v.ageDays > maxAgeDays) {
        return false;
      }
      if (OVERVIEW_STATE.source !== 'All' && v.sources.indexOf(OVERVIEW_STATE.source) === -1) {
        return false;
      }
      return true;
    });
  }

  function renderOverviewScreen() {
    const vulns = getFilteredOverviewVulnerabilities();
    let selectedVuln = vulns.find(function (v) {
      return v.id === OVERVIEW_STATE.selectedCveId;
    });
    if (!selectedVuln && vulns.length > 0) {
      selectedVuln = vulns[0];
      OVERVIEW_STATE.selectedCveId = selectedVuln.id;
    }

    const summaryCardsHtml =
      '<section class="grid-4" aria-label="Summary metrics">' +
        '<div class="stat-card">' +
          '<span class="stat-label">New records (24h)</span>' +
          '<span class="stat-value">' + DATA.summary.newRecords24h.toLocaleString('en-US') + '</span>' +
          '<span class="stat-meta">All active feeds</span>' +
        '</div>' +
        '<div class="stat-card">' +
          '<span class="stat-label">New KEV entries</span>' +
          '<span class="stat-value">' + DATA.summary.newKevEntries.toLocaleString('en-US') + '</span>' +
          '<span class="stat-meta">CISA Known Exploited</span>' +
        '</div>' +
        '<div class="stat-card">' +
          '<span class="stat-label">Multi-feed indicators</span>' +
          '<span class="stat-value">' + DATA.summary.multiFeedIndicators.toLocaleString('en-US') + '</span>' +
          '<span class="stat-meta">Corroborated across &ge;2 feeds</span>' +
        '</div>' +
        '<div class="stat-card">' +
          '<span class="stat-label">Quarantined records</span>' +
          '<span class="stat-value">' + DATA.summary.quarantinedRecords.toLocaleString('en-US') + '</span>' +
          '<span class="stat-meta">Validation failures</span>' +
        '</div>' +
      '</section>';

    const vulnRowsHtml = vulns.length
      ? vulns
          .map(function (v, idx) {
            const band = getPriorityBand(v.score);
            const isSelected = selectedVuln && selectedVuln.id === v.id;
            const sourcesText = v.sources.join(', ');
            return (
              '<tr class="clickable-row' + (isSelected ? ' row-selected' : '') + '" ' +
                'data-cve-id="' + escapeHtml(v.id) + '" ' +
                'title="Click row to inspect score · Click CVE or double-click to open record">' +
                '<td class="mono">' + (idx + 1) + '</td>' +
                '<td><a href="#/record/' + encodeURIComponent(v.id) + '" class="mono">' + escapeHtml(v.id) + '</a></td>' +
                '<td class="mono cell-feed cell-feed-start">' + escapeHtml(v.cvss.toFixed(1)) + '</td>' +
                '<td class="mono cell-feed">' + escapeHtml(v.epss.toFixed(2)) + '</td>' +
                '<td class="cell-feed cell-feed-end">' + (v.kev ? 'Yes' : 'No') + '</td>' +
                '<td>' + escapeHtml(sourcesText) + '</td>' +
                '<td class="mono cell-inference cell-inference-start"><strong>' + escapeHtml(v.score) + '</strong></td>' +
                '<td class="cell-inference cell-inference-end">' +
                  '<span class="badge ' + band.className + '">' + escapeHtml(band.label) + '</span>' +
                '</td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="8" class="muted">No vulnerabilities match the selected filters.</td></tr>';

    const whyScoreHtml = selectedVuln
      ? '<section class="card-inference" aria-label="Score explanation">' +
          '<div class="card-header">' +
            '<div style="display:flex; align-items:center; gap:10px;">' +
              '<h2 class="card-title">Why this score?</h2>' +
              '<span class="badge badge-neutral mono">' + escapeHtml(selectedVuln.id) + '</span>' +
            '</div>' +
            '<span class="provenance-label label-inference">TIFA INFERENCE</span>' +
          '</div>' +
          '<div class="why-score-body">' +
            '<p class="why-score-text">' + escapeHtml(formatWhyScoreSentence(selectedVuln)) + '</p>' +
            '<a href="#/record/' + encodeURIComponent(selectedVuln.id) + '" class="btn btn-primary">Open full details</a>' +
          '</div>' +
        '</section>'
      : '';

    const feedStatusListHtml = DATA.feeds
      .map(function (feed) {
        const eff = getEffectiveFeedDisplay(feed);
        const dotClass = String(eff.status).toLowerCase();
        const noteHtml = eff.status !== 'OK' && eff.note
          ? '<span class="status-note-text">' + escapeHtml(eff.note) + '</span>'
          : '';
        return (
          '<li class="status-list-item">' +
            '<span class="status-name-wrap">' +
              '<span class="status-dot ' + escapeHtml(dotClass) + '" aria-hidden="true"></span>' +
              '<span>' + escapeHtml(feed.name) + '</span>' +
            '</span>' +
            '<span class="status-right-wrap">' +
              noteHtml +
              '<span class="badge ' + getFeedStatusClass(eff.status) + '">' + escapeHtml(eff.status) + '</span>' +
            '</span>' +
          '</li>'
        );
      })
      .join('');

    /* Records by type derived directly from data.js collections */
    const typeCounts = [
      { label: 'Vulnerability', count: DATA.vulnerabilities.length },
      { label: 'URL', count: DATA.indicators.filter(function (i) { return i.type === 'URL'; }).length },
      { label: 'Domain', count: DATA.indicators.filter(function (i) { return i.type === 'Domain'; }).length },
      { label: 'IP', count: DATA.indicators.filter(function (i) { return i.type === 'IP'; }).length }
    ];
    const maxTypeCount = Math.max.apply(
      null,
      typeCounts.map(function (t) { return t.count; }).concat([1])
    );
    const typeBarsHtml = typeCounts
      .map(function (item) {
        const pct = Math.round((item.count / maxTypeCount) * 100);
        return (
          '<div class="bar-row">' +
            '<span class="bar-label">' + escapeHtml(item.label) + '</span>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;"></div></div>' +
            '<span class="bar-value">' + escapeHtml(item.count) + '</span>' +
          '</div>'
        );
      })
      .join('');

    const maxAttackCount = Math.max.apply(
      null,
      DATA.attackCounts.map(function (a) { return a.count; }).concat([1])
    );
    const attackBarsHtml = DATA.attackCounts
      .map(function (tech) {
        const pct = Math.round((tech.count / maxAttackCount) * 100);
        const barTone = tech.count >= 40 ? 'high' : (tech.count >= 25 ? 'medium' : '');
        return (
          '<div class="bar-row" title="' + escapeHtml(tech.id + ' ' + tech.name) + '">' +
            '<span class="bar-label mono">' + escapeHtml(tech.id) + '</span>' +
            '<div class="bar-track"><div class="bar-fill ' + barTone + '" style="width:' + pct + '%;"></div></div>' +
            '<span class="bar-value">' + escapeHtml(tech.count) + '</span>' +
          '</div>'
        );
      })
      .join('');

    return (
      '<div class="page-header">' +
        '<div>' +
          '<h1 class="page-title">Overview</h1>' +
          '<p class="page-subtitle">Aggregated vulnerability priorities, feed status, and inferred technique activity.</p>' +
        '</div>' +
        '<span class="badge badge-neutral mono">Model: ' + escapeHtml(DATA.scoringModel.modelVersion) + '</span>' +
      '</div>' +

      '<section class="filter-bar" aria-label="Overview filters">' +
        '<div class="filter-item">' +
          '<label class="field-label" for="overview-filter-period">Date period</label>' +
          '<select id="overview-filter-period" class="select">' +
            ['Last 7 days', 'Last 30 days', 'Last 90 days', 'All dates'].map(function (opt) {
              return '<option value="' + escapeHtml(opt) + '"' + (OVERVIEW_STATE.period === opt ? ' selected' : '') + '>' + escapeHtml(opt) + '</option>';
            }).join('') +
          '</select>' +
        '</div>' +
        '<div class="filter-item">' +
          '<label class="field-label" for="overview-filter-source">Source</label>' +
          '<select id="overview-filter-source" class="select">' +
            ['All', 'NVD', 'CISA KEV', 'FIRST EPSS'].map(function (opt) {
              const label = opt === 'All' ? 'All sources' : opt;
              return '<option value="' + escapeHtml(opt) + '"' + (OVERVIEW_STATE.source === opt ? ' selected' : '') + '>' + escapeHtml(label) + '</option>';
            }).join('') +
          '</select>' +
        '</div>' +
        '<div class="filter-item">' +
          '<label class="field-label" for="overview-filter-type">Type</label>' +
          '<select id="overview-filter-type" class="select">' +
            ['All', 'Vulnerability', 'Indicator'].map(function (opt) {
              const label = opt === 'All' ? 'All types' : opt;
              return '<option value="' + escapeHtml(opt) + '"' + (OVERVIEW_STATE.type === opt ? ' selected' : '') + '>' + escapeHtml(label) + '</option>';
            }).join('') +
          '</select>' +
        '</div>' +
      '</section>' +

      summaryCardsHtml +

      '<section class="card">' +
        '<div class="card-header">' +
          '<h2 class="card-title">Highest-priority vulnerabilities</h2>' +
          '<span class="muted" style="font-size:12px;">Click a row to inspect score · Click CVE to open record</span>' +
        '</div>' +
        '<div style="overflow-x:auto;">' +
          '<table class="data-table" id="overview-vuln-table">' +
            '<thead>' +
              '<tr>' +
                '<th colspan="2"></th>' +
                '<th colspan="3" class="th-group-feed"><span class="provenance-label label-feed">FEED DATA</span></th>' +
                '<th></th>' +
                '<th colspan="2" class="th-group-inference"><span class="provenance-label label-inference">TIFA INFERENCE</span></th>' +
              '</tr>' +
              '<tr>' +
                '<th>Rank</th>' +
                '<th>CVE</th>' +
                '<th class="col-feed col-feed-start">CVSS</th>' +
                '<th class="col-feed">EPSS</th>' +
                '<th class="col-feed col-feed-end">KEV</th>' +
                '<th>Sources</th>' +
                '<th class="col-inference col-inference-start">Score</th>' +
                '<th class="col-inference col-inference-end">Band</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody>' + vulnRowsHtml + '</tbody>' +
          '</table>' +
        '</div>' +
      '</section>' +

      whyScoreHtml +

      '<section class="grid-3" aria-label="Bottom breakdown">' +
        '<div class="card-feed">' +
          '<div class="card-header">' +
            '<h2 class="card-title">Feed status</h2>' +
            '<span class="provenance-label label-feed">FEED DATA</span>' +
          '</div>' +
          '<ul class="status-list">' + feedStatusListHtml + '</ul>' +
        '</div>' +
        '<div class="card-feed">' +
          '<div class="card-header">' +
            '<h2 class="card-title">Records by type</h2>' +
            '<span class="provenance-label label-feed">FEED DATA</span>' +
          '</div>' +
          '<div class="bar-chart">' + typeBarsHtml + '</div>' +
        '</div>' +
        '<div class="card-inference">' +
          '<div class="card-header">' +
            '<h2 class="card-title">Frequent ATT&amp;CK techniques</h2>' +
            '<span class="provenance-label label-inference">TIFA INFERENCE</span>' +
          '</div>' +
          '<div class="bar-chart">' + attackBarsHtml + '</div>' +
        '</div>' +
      '</section>'
    );
  }

  function bindOverviewEvents() {
    const periodEl = document.getElementById('overview-filter-period');
    const sourceEl = document.getElementById('overview-filter-source');
    const typeEl = document.getElementById('overview-filter-type');

    if (periodEl) {
      periodEl.addEventListener('change', function () {
        OVERVIEW_STATE.period = periodEl.value;
        render();
      });
    }
    if (sourceEl) {
      sourceEl.addEventListener('change', function () {
        OVERVIEW_STATE.source = sourceEl.value;
        render();
      });
    }
    if (typeEl) {
      typeEl.addEventListener('change', function () {
        OVERVIEW_STATE.type = typeEl.value;
        render();
      });
    }

    const table = document.getElementById('overview-vuln-table');
    if (table) {
      const rows = table.querySelectorAll('tbody tr[data-cve-id]');
      rows.forEach(function (row) {
        row.addEventListener('click', function (event) {
          if (event.target && event.target.closest('a')) {
            return;
          }
          OVERVIEW_STATE.selectedCveId = row.getAttribute('data-cve-id');
          render();
        });

        row.addEventListener('dblclick', function () {
          const cveId = row.getAttribute('data-cve-id');
          if (cveId) {
            navigate('#/record/' + encodeURIComponent(cveId));
          }
        });
      });
    }
  }

  function showToast(message) {
    let toastEl = document.getElementById('tifa-toast');
    if (!toastEl) {
      toastEl = document.createElement('div');
      toastEl.id = 'tifa-toast';
      toastEl.className = 'toast';
      toastEl.setAttribute('role', 'status');
      toastEl.setAttribute('aria-live', 'polite');
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = message;
    toastEl.style.display = 'block';
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(function () {
      if (toastEl) {
        toastEl.style.display = 'none';
      }
    }, 3200);
  }

  function normalizeForSearch(text) {
    return String(text || '')
      .toLowerCase()
      .replace(/\[\.\]/g, '.')
      .replace(/^hxxp(s?):\/\//, 'http$1://');
  }

  function isInvalidCveQuery(query) {
    const trimmed = String(query || '').trim();
    if (!trimmed) return false;
    if (!/^cve-/i.test(trimmed)) return false;
    return !/^CVE-\d{4}-\d{4,}$/i.test(trimmed);
  }

  function getCombinedSearchRecords() {
    const vulnRows = DATA.vulnerabilities.map(function (v) {
      let latestLastSeen = v.published || '';
      if (v.provenance && v.provenance.length > 0) {
        v.provenance.forEach(function (p) {
          if (p.lastSeen && p.lastSeen > latestLastSeen) {
            latestLastSeen = p.lastSeen;
          }
        });
      }
      return {
        key: v.id,
        value: v.id,
        type: 'Vulnerability',
        sources: v.sources,
        score: v.score,
        priority: v.priority,
        lastSeen: latestLastSeen,
        isCve: true,
        recordHash: '#/record/' + encodeURIComponent(v.id)
      };
    });

    const indicatorRows = DATA.indicators.map(function (ind) {
      return {
        key: ind.id,
        value: ind.value,
        type: ind.type,
        sources: ind.sources,
        score: ind.score,
        priority: ind.priority,
        lastSeen: ind.lastSeen,
        isCve: false,
        recordHash: null
      };
    });

    return vulnRows.concat(indicatorRows);
  }

  function getSearchValidationError() {
    if (isInvalidCveQuery(SEARCH_STATE.query)) {
      return 'Invalid CVE format. Example: CVE-2026-0001';
    }
    const minVal = SEARCH_STATE.scoreMin !== '' ? Number(SEARCH_STATE.scoreMin) : null;
    const maxVal = SEARCH_STATE.scoreMax !== '' ? Number(SEARCH_STATE.scoreMax) : null;
    if ((minVal !== null && (isNaN(minVal) || minVal < 0 || minVal > 100)) ||
        (maxVal !== null && (isNaN(maxVal) || maxVal < 0 || maxVal > 100))) {
      return 'Score range values must be between 0 and 100.';
    }
    if (minVal !== null && maxVal !== null && minVal > maxVal) {
      return 'Invalid score range: minimum score cannot exceed maximum score.';
    }
    if (SEARCH_STATE.dateFrom && SEARCH_STATE.dateTo && SEARCH_STATE.dateFrom > SEARCH_STATE.dateTo) {
      return 'Invalid date range: start date cannot be after end date.';
    }
    return '';
  }

  function getFilteredSearchResults() {
    if (getSearchValidationError()) {
      return [];
    }

    const qNorm = normalizeForSearch(SEARCH_STATE.query.trim());
    const minScore = SEARCH_STATE.scoreMin !== '' ? Number(SEARCH_STATE.scoreMin) : null;
    const maxScore = SEARCH_STATE.scoreMax !== '' ? Number(SEARCH_STATE.scoreMax) : null;

    return getCombinedSearchRecords().filter(function (row) {
      if (qNorm) {
        const matchVal = normalizeForSearch(row.value).indexOf(qNorm) !== -1;
        const matchType = row.type.toLowerCase().indexOf(qNorm) !== -1;
        const matchSources = row.sources.join(' ').toLowerCase().indexOf(qNorm) !== -1;
        if (!matchVal && !matchType && !matchSources) {
          return false;
        }
      }

      if (SEARCH_STATE.source !== 'All' && row.sources.indexOf(SEARCH_STATE.source) === -1) {
        return false;
      }
      if (SEARCH_STATE.type !== 'All' && row.type !== SEARCH_STATE.type) {
        return false;
      }
      if (SEARCH_STATE.severity !== 'All' && row.priority !== SEARCH_STATE.severity) {
        return false;
      }
      if (SEARCH_STATE.dateFrom && row.lastSeen < SEARCH_STATE.dateFrom) {
        return false;
      }
      if (SEARCH_STATE.dateTo && row.lastSeen > SEARCH_STATE.dateTo) {
        return false;
      }
      if (minScore !== null && !isNaN(minScore) && row.score < minScore) {
        return false;
      }
      if (maxScore !== null && !isNaN(maxScore) && row.score > maxScore) {
        return false;
      }

      return true;
    });
  }

  function renderSearchScreen() {
    const validationError = getSearchValidationError();
    const results = getFilteredSearchResults();
    const visibleSelectedCount = results.filter(function (row) {
      return Boolean(SEARCH_STATE.selectedKeys[row.key]);
    }).length;
    const allVisibleChecked = results.length > 0 && visibleSelectedCount === results.length;

    const sourceOptions = ['All', 'NVD', 'CISA KEV', 'FIRST EPSS', 'URLhaus', 'ThreatFox'];
    const typeOptions = ['All', 'Vulnerability', 'URL', 'Domain', 'IP'];
    const severityOptions = ['All', 'High', 'Medium', 'Low'];

    let tableBodyHtml = '';
    if (validationError) {
      tableBodyHtml =
        '<tr><td colspan="7">' +
          '<div class="error-banner" role="alert">' + escapeHtml(validationError) + '</div>' +
        '</td></tr>';
    } else if (results.length === 0) {
      tableBodyHtml =
        '<tr><td colspan="7" class="muted">No matching records were found.</td></tr>';
    } else {
      tableBodyHtml = results
        .map(function (row) {
          const band = getPriorityBand(row.score);
          const isChecked = Boolean(SEARCH_STATE.selectedKeys[row.key]);
          const valueHtml = row.isCve
            ? '<span class="mono" style="color:var(--accent); font-weight:600;">' + escapeHtml(row.value) + '</span>'
            : '<span class="defanged">' + escapeHtml(row.value) + '</span>';

          return (
            '<tr class="' + (row.isCve ? 'clickable-row' : '') + '"' +
              (row.isCve ? ' data-record-hash="' + escapeHtml(row.recordHash) + '" title="Click row to open ' + escapeHtml(row.value) + '"' : '') + '>' +
              '<td class="checkbox-cell">' +
                '<input type="checkbox" class="search-row-checkbox" data-row-key="' + escapeHtml(row.key) + '"' +
                  (isChecked ? ' checked' : '') + ' aria-label="Select ' + escapeHtml(row.value) + '" />' +
              '</td>' +
              '<td>' + valueHtml + '</td>' +
              '<td><span class="badge badge-neutral">' + escapeHtml(row.type) + '</span></td>' +
              '<td class="cell-feed cell-feed-start cell-feed-end">' + escapeHtml(row.sources.join(', ')) + '</td>' +
              '<td class="mono cell-inference cell-inference-start"><strong>' + escapeHtml(row.score) + '</strong></td>' +
              '<td class="cell-inference cell-inference-end">' +
                '<span class="badge ' + band.className + '">' + escapeHtml(band.label) + '</span>' +
              '</td>' +
              '<td class="mono nowrap">' + escapeHtml(row.lastSeen) + '</td>' +
            '</tr>'
          );
        })
        .join('');
    }

    return (
      '<div class="page-header">' +
        '<div>' +
          '<h1 class="page-title">Search</h1>' +
          '<p class="page-subtitle">Query aggregated vulnerabilities and threat indicators across all reporting feeds.</p>' +
        '</div>' +
        '<span class="badge badge-neutral mono">' + results.length + ' record' + (results.length === 1 ? '' : 's') + '</span>' +
      '</div>' +

      '<section class="search-hero" aria-label="Search and filters">' +
        '<form id="search-main-form" class="search-main-form">' +
          '<input ' +
            'id="search-main-input" ' +
            'class="input search-main-input mono" ' +
            'type="text" ' +
            'placeholder="Enter CVE, IP address, domain, URL or file hash" ' +
            'value="' + escapeHtml(SEARCH_STATE.query) + '" ' +
            'aria-label="Search query" ' +
          '/>' +
          '<button type="submit" class="btn btn-primary">Search</button>' +
        '</form>' +

        '<form id="search-filters-form" class="search-filters-grid" novalidate>' +
          '<div class="field-group">' +
            '<label class="field-label" for="search-filter-source">Source</label>' +
            '<select id="search-filter-source" class="select">' +
              sourceOptions.map(function (opt) {
                return '<option value="' + escapeHtml(opt) + '"' + (SEARCH_STATE.source === opt ? ' selected' : '') + '>' + escapeHtml(opt === 'All' ? 'All sources' : opt) + '</option>';
              }).join('') +
            '</select>' +
          '</div>' +

          '<div class="field-group">' +
            '<label class="field-label" for="search-filter-type">Type</label>' +
            '<select id="search-filter-type" class="select">' +
              typeOptions.map(function (opt) {
                return '<option value="' + escapeHtml(opt) + '"' + (SEARCH_STATE.type === opt ? ' selected' : '') + '>' + escapeHtml(opt === 'All' ? 'All types' : opt) + '</option>';
              }).join('') +
            '</select>' +
          '</div>' +

          '<div class="field-group">' +
            '<label class="field-label" for="search-filter-severity">Severity</label>' +
            '<select id="search-filter-severity" class="select">' +
              severityOptions.map(function (opt) {
                return '<option value="' + escapeHtml(opt) + '"' + (SEARCH_STATE.severity === opt ? ' selected' : '') + '>' + escapeHtml(opt === 'All' ? 'All severities' : opt) + '</option>';
              }).join('') +
            '</select>' +
          '</div>' +

          '<div class="field-group">' +
            '<label class="field-label" for="search-date-from">Date range</label>' +
            '<div class="search-filter-pair">' +
              '<input id="search-date-from" class="input" type="date" value="' + escapeHtml(SEARCH_STATE.dateFrom) + '" aria-label="Date from" />' +
              '<input id="search-date-to" class="input" type="date" value="' + escapeHtml(SEARCH_STATE.dateTo) + '" aria-label="Date to" />' +
            '</div>' +
          '</div>' +

          '<div class="field-group">' +
            '<label class="field-label" for="search-score-min">Score range</label>' +
            '<div class="search-filter-pair">' +
              '<input id="search-score-min" class="input" type="number" min="0" max="100" placeholder="Min" value="' + escapeHtml(SEARCH_STATE.scoreMin) + '" aria-label="Minimum score" />' +
              '<input id="search-score-max" class="input" type="number" min="0" max="100" placeholder="Max" value="' + escapeHtml(SEARCH_STATE.scoreMax) + '" aria-label="Maximum score" />' +
            '</div>' +
          '</div>' +

          '<div class="search-filter-actions" style="grid-column: 1 / -1;">' +
            '<button id="search-reset-btn" type="button" class="btn btn-ghost">Reset</button>' +
            '<button type="submit" class="btn btn-primary">Apply</button>' +
          '</div>' +
        '</form>' +
      '</section>' +

      '<section class="card">' +
        '<div class="card-header results-toolbar">' +
          '<div>' +
            '<h2 class="card-title">Search Results</h2>' +
            '<span class="muted" style="font-size:12px;">' + visibleSelectedCount + ' selected · Click a CVE row to open full record details</span>' +
          '</div>' +
          '<div class="export-actions">' +
            '<button id="export-stix-btn" type="button" class="btn"' + (visibleSelectedCount === 0 ? ' disabled' : '') + '>Export selected as STIX 2.1</button>' +
            '<button id="export-json-btn" type="button" class="btn"' + (visibleSelectedCount === 0 ? ' disabled' : '') + '>Export selected as JSON</button>' +
          '</div>' +
        '</div>' +

        '<div style="overflow-x:auto;">' +
          '<table class="data-table" id="search-results-table">' +
            '<thead>' +
              '<tr>' +
                '<th style="width:36px;">' +
                  '<input id="search-select-all" type="checkbox"' + (allVisibleChecked ? ' checked' : '') + (results.length === 0 ? ' disabled' : '') + ' aria-label="Select all results" />' +
                '</th>' +
                '<th>Value</th>' +
                '<th>Type</th>' +
                '<th class="col-feed col-feed-start col-feed-end">Reporting sources</th>' +
                '<th class="col-inference col-inference-start">Score</th>' +
                '<th class="col-inference col-inference-end">Band</th>' +
                '<th>Last seen</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody>' + tableBodyHtml + '</tbody>' +
          '</table>' +
        '</div>' +
      '</section>'
    );
  }

  function syncSearchInputsToState() {
    const qEl = document.getElementById('search-main-input');
    const sourceEl = document.getElementById('search-filter-source');
    const typeEl = document.getElementById('search-filter-type');
    const severityEl = document.getElementById('search-filter-severity');
    const fromEl = document.getElementById('search-date-from');
    const toEl = document.getElementById('search-date-to');
    const minEl = document.getElementById('search-score-min');
    const maxEl = document.getElementById('search-score-max');

    if (qEl) SEARCH_STATE.query = qEl.value.trim();
    if (sourceEl) SEARCH_STATE.source = sourceEl.value;
    if (typeEl) SEARCH_STATE.type = typeEl.value;
    if (severityEl) SEARCH_STATE.severity = severityEl.value;
    if (fromEl) SEARCH_STATE.dateFrom = fromEl.value;
    if (toEl) SEARCH_STATE.dateTo = toEl.value;
    if (minEl) SEARCH_STATE.scoreMin = minEl.value.trim();
    if (maxEl) SEARCH_STATE.scoreMax = maxEl.value.trim();
  }

  function bindSearchEvents() {
    const mainForm = document.getElementById('search-main-form');
    const filtersForm = document.getElementById('search-filters-form');
    const resetBtn = document.getElementById('search-reset-btn');
    const selectAllEl = document.getElementById('search-select-all');
    const stixBtn = document.getElementById('export-stix-btn');
    const jsonBtn = document.getElementById('export-json-btn');
    const table = document.getElementById('search-results-table');

    if (mainForm) {
      mainForm.addEventListener('submit', function (event) {
        event.preventDefault();
        syncSearchInputsToState();
        render();
      });
    }

    if (filtersForm) {
      filtersForm.addEventListener('submit', function (event) {
        event.preventDefault();
        syncSearchInputsToState();
        render();
      });
    }

    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        SEARCH_STATE.query = '';
        SEARCH_STATE.source = 'All';
        SEARCH_STATE.type = 'All';
        SEARCH_STATE.severity = 'All';
        SEARCH_STATE.dateFrom = '';
        SEARCH_STATE.dateTo = '';
        SEARCH_STATE.scoreMin = '';
        SEARCH_STATE.scoreMax = '';
        SEARCH_STATE.selectedKeys = {};
        if (window.location.hash !== '#/search') {
          navigate('#/search');
        } else {
          render();
        }
      });
    }

    if (selectAllEl) {
      selectAllEl.addEventListener('change', function () {
        const visible = getFilteredSearchResults();
        visible.forEach(function (row) {
          if (selectAllEl.checked) {
            SEARCH_STATE.selectedKeys[row.key] = true;
          } else {
            delete SEARCH_STATE.selectedKeys[row.key];
          }
        });
        render();
      });
    }

    if (table) {
      const checkboxes = table.querySelectorAll('.search-row-checkbox');
      checkboxes.forEach(function (cb) {
        cb.addEventListener('click', function (event) {
          event.stopPropagation();
        });
        cb.addEventListener('change', function () {
          const key = cb.getAttribute('data-row-key');
          if (cb.checked) {
            SEARCH_STATE.selectedKeys[key] = true;
          } else {
            delete SEARCH_STATE.selectedKeys[key];
          }
          render();
        });
      });

      const cveRows = table.querySelectorAll('tbody tr[data-record-hash]');
      cveRows.forEach(function (row) {
        row.addEventListener('click', function (event) {
          if (event.target && (event.target.closest('input[type="checkbox"]') || event.target.closest('.checkbox-cell'))) {
            return;
          }
          const targetHash = row.getAttribute('data-record-hash');
          if (targetHash) {
            navigate(targetHash);
          }
        });
      });
    }

    if (stixBtn) {
      stixBtn.addEventListener('click', function () {
        if (!stixBtn.disabled) {
          showToast('Export prepared.');
        }
      });
    }

    if (jsonBtn) {
      jsonBtn.addEventListener('click', function () {
        if (!jsonBtn.disabled) {
          showToast('Export prepared.');
        }
      });
    }
  }

  function getRelationshipBadgeHtml(rel) {
    const methodLower = String(rel.method || '').toLowerCase();
    if (methodLower === 'exact match') {
      return '<span class="badge rel-badge-exact">Exact match</span>';
    }
    if (methodLower === 'source-declared') {
      return '<span class="badge rel-badge-declared">Source-declared</span>';
    }
    return (
      '<span class="badge rel-badge-rule">Rule-derived</span>' +
      '<span class="rel-subtext">inferred, not confirmed</span>'
    );
  }

  function renderRecordScreen(recordId) {
    const vuln = DATA.vulnerabilities.find(function (item) {
      return item.id === recordId;
    });

    if (!vuln) {
      return (
        '<div class="page-header">' +
          '<div>' +
            '<h1 class="page-title mono">' + escapeHtml(recordId) + '</h1>' +
            '<p class="page-subtitle">Record not found.</p>' +
          '</div>' +
          '<a href="#/search" class="btn">Back to Search</a>' +
        '</div>' +
        '<div class="card"><p class="muted" style="margin:0;">No vulnerability record found for <span class="mono">' + escapeHtml(recordId) + '</span>.</p></div>'
      );
    }

    const band = getPriorityBand(vuln.score);
    const uiState = getRecordUiState(vuln.id);
    const kevEntry = (vuln.provenance || []).find(function (p) {
      return p.feed === 'CISA KEV';
    });
    const kevDisplay = vuln.kev
      ? 'Yes' + (kevEntry && kevEntry.firstSeen ? ' (' + kevEntry.firstSeen + ')' : '')
      : 'No (Not listed)';

    const w = DATA.scoringModel.weights;
    const c = vuln.factorContributions;
    const factorRows = [
      { name: 'CVSS', raw: vuln.cvss.toFixed(1), weight: w.cvss.toFixed(2), contrib: c.cvss },
      { name: 'EPSS', raw: vuln.epss.toFixed(2), weight: w.epss.toFixed(2), contrib: c.epss },
      { name: 'KEV', raw: vuln.kev ? 'Yes' : 'No', weight: w.kev.toFixed(2), contrib: c.kev },
      { name: 'Recency', raw: vuln.ageDays + ' days', weight: w.recency.toFixed(2), contrib: c.recency },
      { name: 'Evidence', raw: vuln.nvdStatus, weight: w.evidence.toFixed(2), contrib: c.evidence }
    ];

    const factorRowsHtml = factorRows
      .map(function (f) {
        const barPct = Math.min(100, Math.max(0, Math.round(f.contrib)));
        return (
          '<tr>' +
            '<td>' + escapeHtml(f.name) + '</td>' +
            '<td class="mono">' + escapeHtml(f.raw) + '</td>' +
            '<td class="mono">' + escapeHtml(f.weight) + '</td>' +
            '<td>' +
              '<div class="contrib-cell">' +
                '<span class="mono" style="width:40px;">' + escapeHtml(f.contrib.toFixed(1)) + '</span>' +
                '<div class="mini-bar-track"><div class="mini-bar-fill" style="width:' + barPct + '%;"></div></div>' +
              '</div>' +
            '</td>' +
          '</tr>'
        );
      })
      .join('');

    const contribSum = Math.round((c.cvss + c.epss + c.kev + c.recency + c.evidence) * 10) / 10;
    const missingSignals = [];
    if (vuln.cvss == null) missingSignals.push('CVSS');
    if (vuln.epss == null) missingSignals.push('EPSS');
    if (vuln.kev == null) missingSignals.push('KEV');
    const missingLine = missingSignals.length === 0 ? 'Missing signals: none' : 'Missing signals: ' + missingSignals.join(', ');

    const relRowsHtml = vuln.relationships && vuln.relationships.length
      ? vuln.relationships
          .map(function (rel) {
            const isUrl = String(rel.targetType).toLowerCase().indexOf('url') !== -1;
            const targetHtml = isUrl
              ? '<span class="defanged">' + escapeHtml(rel.target) + '</span>'
              : '<span class="mono">' + escapeHtml(rel.target) + '</span>';
            return (
              '<tr>' +
                '<td>' + targetHtml + '</td>' +
                '<td>' + escapeHtml(rel.targetType) + '</td>' +
                '<td>' + getRelationshipBadgeHtml(rel) + '</td>' +
                '<td class="mono">' + escapeHtml(rel.rule || '—') + '</td>' +
                '<td>' + escapeHtml(rel.evidence) + '</td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="5" class="muted">No related objects recorded for this CVE.</td></tr>';

    const provRowsHtml = (vuln.provenance || [])
      .map(function (p) {
        return (
          '<tr>' +
            '<td>' + escapeHtml(p.feed) + '</td>' +
            '<td class="mono">' + escapeHtml(p.firstSeen) + '</td>' +
            '<td class="mono">' + escapeHtml(p.lastSeen) + '</td>' +
            '<td class="mono">' + escapeHtml(p.originalId) + '</td>' +
          '</tr>'
        );
      })
      .join('');

    const notesListHtml = uiState.notes
      .map(function (n) {
        return (
          '<li class="note-item">' +
            '<div class="note-meta mono">' + escapeHtml(n.timestamp) + ' · ' + escapeHtml(n.author) + '</div>' +
            '<div>' + escapeHtml(n.text) + '</div>' +
          '</li>'
        );
      })
      .join('');

    return (
      '<div class="page-header">' +
        '<div class="record-header-meta">' +
          '<h1 class="page-title mono">' + escapeHtml(vuln.id) + '</h1>' +
          '<span class="badge badge-neutral">Vulnerability</span>' +
          '<span class="badge ' + band.className + '">' + escapeHtml(vuln.score + ' – ' + band.label) + '</span>' +
        '</div>' +
        '<div class="record-header-actions">' +
          '<button id="record-investigate-btn" type="button" class="btn' + (uiState.investigating ? ' btn-active-flag' : '') + '">' +
            (uiState.investigating ? 'Marked for investigation' : 'Mark for investigation') +
          '</button>' +
          '<button id="record-add-note-btn" type="button" class="btn">Add note</button>' +
          '<button id="record-export-btn" type="button" class="btn btn-primary">Export STIX 2.1 / JSON</button>' +
        '</div>' +
      '</div>' +

      '<div class="record-columns">' +
        '<div class="record-col">' +
          '<section class="card-feed" aria-label="Feed attributes">' +
            '<div class="card-header">' +
              '<h2 class="card-title">Vulnerability Feed Record</h2>' +
              '<span class="provenance-label label-feed">FEED DATA</span>' +
            '</div>' +
            '<div class="kv-grid">' +
              '<div class="kv-item">' +
                '<span class="kv-label">CVSS</span>' +
                '<span class="kv-value mono">' + escapeHtml(vuln.cvss.toFixed(1)) + '</span>' +
              '</div>' +
              '<div class="kv-item">' +
                '<span class="kv-label">EPSS</span>' +
                '<span class="kv-value mono">' + escapeHtml(vuln.epss.toFixed(2)) + '</span>' +
              '</div>' +
              '<div class="kv-item">' +
                '<span class="kv-label">KEV status &amp; date</span>' +
                '<span class="kv-value">' + escapeHtml(kevDisplay) + '</span>' +
              '</div>' +
              '<div class="kv-item">' +
                '<span class="kv-label">NVD status</span>' +
                '<span class="kv-value">' + escapeHtml(vuln.nvdStatus) + '</span>' +
              '</div>' +
              '<div class="kv-item" style="grid-column: 1 / -1; border-bottom:none; padding-bottom:0;">' +
                '<span class="kv-label">Published date</span>' +
                '<span class="kv-value mono">' + escapeHtml(vuln.published) + '</span>' +
              '</div>' +
            '</div>' +
          '</section>' +

          '<section class="card-inference" aria-label="Score inference breakdown">' +
            '<div class="card-header">' +
              '<h2 class="card-title">Why this score?</h2>' +
              '<span class="provenance-label label-inference">TIFA INFERENCE</span>' +
            '</div>' +
            '<div class="muted" style="font-size:12px; margin-bottom:12px;">' +
              'Model version: <span class="mono">' + escapeHtml(DATA.scoringModel.modelVersion) + '</span>' +
            '</div>' +
            '<div style="overflow-x:auto;">' +
              '<table class="data-table">' +
                '<thead>' +
                  '<tr>' +
                    '<th>Factor</th>' +
                    '<th>Raw value</th>' +
                    '<th>Weight</th>' +
                    '<th>Contribution</th>' +
                  '</tr>' +
                '</thead>' +
                '<tbody>' +
                  factorRowsHtml +
                  '<tr class="total-row">' +
                    '<td>Total</td>' +
                    '<td class="mono">—</td>' +
                    '<td class="mono">1.00</td>' +
                    '<td class="mono">' + escapeHtml(contribSum.toFixed(1)) + ' \u2192 ' + escapeHtml(vuln.score) + ' (' + escapeHtml(band.label) + ')</td>' +
                  '</tr>' +
                '</tbody>' +
              '</table>' +
            '</div>' +
            '<div class="muted" style="font-size:12px; margin-top:10px;">' +
              'Rounding: contributions are shown to one decimal place and sum to ' + escapeHtml(contribSum.toFixed(1)) +
              '; the priority score is rounded to the nearest whole number (' + escapeHtml(vuln.score) + ').' +
            '</div>' +
            '<div class="missing-signals-line">' + escapeHtml(missingLine) + '</div>' +
            '<p style="margin:12px 0 0; font-size:13px; line-height:1.6;">' + escapeHtml(formatWhyScoreSentence(vuln)) + '</p>' +
          '</section>' +
        '</div>' +

        '<div class="record-col">' +
          '<section class="card" aria-label="Related objects">' +
            '<div class="card-header">' +
              '<h2 class="card-title">Related objects</h2>' +
              '<span class="badge badge-neutral">' + (vuln.relationships ? vuln.relationships.length : 0) + ' link' + ((vuln.relationships && vuln.relationships.length === 1) ? '' : 's') + '</span>' +
            '</div>' +
            '<div style="overflow-x:auto;">' +
              '<table class="data-table">' +
                '<thead>' +
                  '<tr>' +
                    '<th>Object</th>' +
                    '<th>Type</th>' +
                    '<th>Label</th>' +
                    '<th>Rule ID</th>' +
                    '<th>Evidence</th>' +
                  '</tr>' +
                '</thead>' +
                '<tbody>' + relRowsHtml + '</tbody>' +
              '</table>' +
            '</div>' +
            '<div class="rel-legend">' +
              '<span class="rel-legend-item"><span class="badge rel-badge-exact">Exact match</span> Direct identifier match</span>' +
              '<span class="rel-legend-item"><span class="badge rel-badge-declared">Source-declared</span> Reported by feed</span>' +
              '<span class="rel-legend-item"><span class="badge rel-badge-rule">Rule-derived</span> Inferred, not confirmed</span>' +
            '</div>' +
          '</section>' +

          '<section class="card-feed" aria-label="Source provenance">' +
            '<div class="card-header">' +
              '<h2 class="card-title">Source provenance</h2>' +
              '<span class="provenance-label label-feed">FEED DATA</span>' +
            '</div>' +
            '<div style="overflow-x:auto;">' +
              '<table class="data-table">' +
                '<thead>' +
                  '<tr>' +
                    '<th>Feed</th>' +
                    '<th>First seen</th>' +
                    '<th>Last seen</th>' +
                    '<th>Original ID</th>' +
                  '</tr>' +
                '</thead>' +
                '<tbody>' + provRowsHtml + '</tbody>' +
              '</table>' +
            '</div>' +
          '</section>' +

          '<section class="card" aria-label="Analyst notes">' +
            '<div class="card-header">' +
              '<h2 class="card-title">Analyst notes</h2>' +
              '<span class="badge ' + (uiState.investigating ? 'badge-high' : 'badge-neutral') + '">' +
                (uiState.investigating ? 'Flagged for investigation' : 'Not flagged') +
              '</span>' +
            '</div>' +

            '<div class="flag-toggle-row">' +
              '<div>' +
                '<div style="font-size:13px; font-weight:500;">Investigation flag</div>' +
                '<div class="muted" style="font-size:12px;">Track whether this vulnerability is under active analyst triage.</div>' +
              '</div>' +
              '<button id="record-flag-toggle" type="button" class="toggle-btn' + (uiState.investigating ? ' is-on' : '') + '" aria-pressed="' + (uiState.investigating ? 'true' : 'false') + '">' +
                '<span class="toggle-knob" aria-hidden="true"></span>' +
                '<span>' + (uiState.investigating ? 'ON' : 'OFF') + '</span>' +
              '</button>' +
            '</div>' +

            '<ul class="notes-list">' + notesListHtml + '</ul>' +

            '<form id="record-note-form" class="field-group" novalidate>' +
              '<label class="field-label" for="record-note-input">New analyst note</label>' +
              (uiState.noteError
                ? '<div class="error-banner" role="alert">' + escapeHtml(uiState.noteError) + '</div>'
                : '') +
              '<textarea id="record-note-input" class="textarea" placeholder="Add triage context or verification notes..."></textarea>' +
              '<div style="display:flex; justify-content:flex-end;">' +
                '<button type="submit" class="btn btn-primary">Save note</button>' +
              '</div>' +
            '</form>' +
          '</section>' +
        '</div>' +
      '</div>' +

      '<div class="decision-support-note">' +
        'Scores and relationships are decision support only. TIFA never blocks or remediates automatically.' +
      '</div>'
    );
  }

  function bindRecordEvents(recordId, user) {
    const uiState = getRecordUiState(recordId);
    const headerInvestigateBtn = document.getElementById('record-investigate-btn');
    const flagToggleBtn = document.getElementById('record-flag-toggle');
    const addNoteBtn = document.getElementById('record-add-note-btn');
    const exportBtn = document.getElementById('record-export-btn');
    const noteForm = document.getElementById('record-note-form');
    const noteInput = document.getElementById('record-note-input');

    function toggleFlag() {
      uiState.investigating = !uiState.investigating;
      render();
    }

    if (headerInvestigateBtn) {
      headerInvestigateBtn.addEventListener('click', toggleFlag);
    }
    if (flagToggleBtn) {
      flagToggleBtn.addEventListener('click', toggleFlag);
    }
    if (addNoteBtn && noteInput) {
      addNoteBtn.addEventListener('click', function () {
        noteInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
        noteInput.focus();
      });
    }
    if (exportBtn) {
      exportBtn.addEventListener('click', function () {
        showToast('Export prepared.');
      });
    }
    if (noteForm && noteInput) {
      noteForm.addEventListener('submit', function (event) {
        event.preventDefault();
        const text = noteInput.value.trim();
        if (!text) {
          uiState.noteError = 'Enter a note before saving.';
          render();
          return;
        }
        uiState.noteError = '';
        uiState.notes.push({
          author: user ? user.username : 'analyst01',
          timestamp: '2026-12-08 23:44',
          text: text
        });
        render();
      });
    }
  }

  function renderFeedsScreen() {
    const activeTab = FEEDS_STATE.activeTab;

    const healthRowsHtml = DATA.feeds
      .map(function (feed) {
        const eff = getEffectiveFeedDisplay(feed);
        return (
          '<tr>' +
            '<td><strong>' + escapeHtml(feed.name) + '</strong></td>' +
            '<td><span class="badge ' + getFeedStatusClass(eff.status) + '">' + escapeHtml(eff.status) + '</span></td>' +
            '<td class="mono">' + escapeHtml(feed.lastSuccess) + '</td>' +
            '<td class="mono">' + escapeHtml(feed.lastAttempt || feed.lastSuccess) + '</td>' +
            '<td class="' + (eff.status === 'Failed' ? '' : 'muted') + '">' + escapeHtml(eff.failureInfo) + '</td>' +
            '<td style="text-align:right;">' +
              '<button type="button" class="btn nowrap collect-now-btn" data-feed-id="' + escapeHtml(feed.id) + '">Collect now</button>' +
            '</td>' +
          '</tr>'
        );
      })
      .join('');

    const quarantineRowsHtml = DATA.quarantine
      .map(function (item) {
        const isReviewed = Boolean(FEEDS_STATE.reviewedIds[item.id]);
        const currentStatus = isReviewed ? 'Reviewed' : item.status;
        const statusClass = isReviewed ? 'badge-low' : 'badge-medium';
        return (
          '<tr>' +
            '<td class="mono">' + escapeHtml(item.time) + '</td>' +
            '<td>' + escapeHtml(item.feed) + '</td>' +
            '<td><span class="defanged">' + escapeHtml(item.rawValue) + '</span></td>' +
            '<td>' + escapeHtml(item.reason) + '</td>' +
            '<td><span class="badge ' + statusClass + '">' + escapeHtml(currentStatus) + '</span></td>' +
            '<td style="text-align:right;">' +
              '<button type="button" class="btn nowrap mark-reviewed-btn" data-quarantine-id="' + escapeHtml(item.id) + '">' +
                (isReviewed ? 'Undo review' : 'Mark reviewed') +
              '</button>' +
            '</td>' +
          '</tr>'
        );
      })
      .join('');

    const healthTabHtml =
      '<section class="card-feed" aria-label="Feed Health">' +
        '<div class="card-header">' +
          '<h2 class="card-title">Feed Health</h2>' +
          '<span class="provenance-label label-feed">FEED DATA</span>' +
        '</div>' +
        '<div style="overflow-x:auto;">' +
          '<table class="data-table">' +
            '<thead>' +
              '<tr>' +
                '<th>Feed</th>' +
                '<th>Status</th>' +
                '<th>Last successful collection</th>' +
                '<th>Last attempt</th>' +
                '<th>Failure info</th>' +
                '<th style="text-align:right;">Action</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody>' + healthRowsHtml + '</tbody>' +
          '</table>' +
        '</div>' +
        '<div class="status-legend">' +
          '<span class="status-legend-item"><span class="badge status-ok">OK</span> Operating on schedule</span>' +
          '<span class="status-legend-item"><span class="badge status-outdated">Outdated</span> Past expected refresh window</span>' +
          '<span class="status-legend-item"><span class="badge status-failed">Failed</span> Collection error on last attempt</span>' +
          '<span class="status-legend-item"><span class="badge status-blocked">Blocked</span> Disabled or blocked by policy</span>' +
        '</div>' +
      '</section>';

    const quarantineTabHtml =
      '<section class="card-feed" aria-label="Quarantined Records">' +
        '<div class="card-header">' +
          '<div>' +
            '<h2 class="card-title">Quarantined Records</h2>' +
            '<div class="muted" style="font-size:12px; margin-top:2px;">Showing ' + DATA.quarantine.length + ' most recent of ' + DATA.summary.quarantinedRecords + ' quarantined records.</div>' +
          '</div>' +
          '<span class="provenance-label label-feed">FEED DATA</span>' +
        '</div>' +
        '<div class="decision-support-note" style="margin-bottom:14px;">' +
          'Raw content is shown as plain text and is never opened or executed.' +
        '</div>' +
        '<div style="overflow-x:auto;">' +
          '<table class="data-table">' +
            '<thead>' +
              '<tr>' +
                '<th>Time</th>' +
                '<th>Feed</th>' +
                '<th>Raw content</th>' +
                '<th>Rejection reason</th>' +
                '<th>Status</th>' +
                '<th style="text-align:right;">Action</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody>' + quarantineRowsHtml + '</tbody>' +
          '</table>' +
        '</div>' +
      '</section>';

    return (
      '<div class="page-header">' +
        '<div>' +
          '<h1 class="page-title">Feed Health &amp; Quarantine</h1>' +
          '<p class="page-subtitle">Monitor ingestion pipelines and review rejected malformed feed records.</p>' +
        '</div>' +
        '<span class="badge badge-neutral">Administrator</span>' +
      '</div>' +

      '<div class="tabs-bar" role="tablist" aria-label="Feed management tabs">' +
        '<button id="feeds-tab-health" type="button" role="tab" aria-selected="' + (activeTab === 'health' ? 'true' : 'false') + '" class="tab-btn' + (activeTab === 'health' ? ' active' : '') + '">' +
          'Feed Health' +
        '</button>' +
        '<button id="feeds-tab-quarantine" type="button" role="tab" aria-selected="' + (activeTab === 'quarantine' ? 'true' : 'false') + '" class="tab-btn' + (activeTab === 'quarantine' ? ' active' : '') + '">' +
          'Quarantined Records' +
        '</button>' +
      '</div>' +

      (activeTab === 'health' ? healthTabHtml : quarantineTabHtml)
    );
  }

  function bindFeedsEvents() {
    const healthTabBtn = document.getElementById('feeds-tab-health');
    const quarantineTabBtn = document.getElementById('feeds-tab-quarantine');

    if (healthTabBtn) {
      healthTabBtn.addEventListener('click', function () {
        FEEDS_STATE.activeTab = 'health';
        render();
      });
    }
    if (quarantineTabBtn) {
      quarantineTabBtn.addEventListener('click', function () {
        FEEDS_STATE.activeTab = 'quarantine';
        render();
      });
    }

    document.querySelectorAll('.collect-now-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        showToast('Collection requested.');
      });
    });

    document.querySelectorAll('.mark-reviewed-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const qId = btn.getAttribute('data-quarantine-id');
        if (qId) {
          if (FEEDS_STATE.reviewedIds[qId]) {
            delete FEEDS_STATE.reviewedIds[qId];
          } else {
            FEEDS_STATE.reviewedIds[qId] = true;
          }
          render();
        }
      });
    });
  }

  function isAllowedFeedUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!/^https:\/\//i.test(trimmed)) {
      return false;
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'https:') return false;
      if (parsed.username || parsed.password) return false;
      const host = parsed.hostname.toLowerCase();
      return DATA.allowedFeedDomains.some(function (domain) {
        return host === domain || host.slice(-(domain.length + 1)) === '.' + domain;
      });
    } catch (_) {
      return false;
    }
  }

  function renderAdminScreen() {
    const activeTab = ADMIN_STATE.activeTab;
    let tabContentHtml = '';

    if (activeTab === 'sources') {
      const feedRowsHtml = DATA.feeds
        .map(function (feed) {
          const isEditing = ADMIN_STATE.editingFeedId === feed.id;
          return (
            '<tr class="' + (isEditing ? 'row-selected' : '') + '">' +
              '<td><strong>' + escapeHtml(feed.name) + '</strong></td>' +
              '<td><span class="defanged">' + escapeHtml(feed.url) + '</span></td>' +
              '<td>' + escapeHtml(feed.accessMethod) + '</td>' +
              '<td>' + escapeHtml(feed.schedule) + '</td>' +
              '<td>' +
                '<button type="button" class="toggle-btn feed-enabled-toggle' + (feed.enabled ? ' is-on' : '') + '" ' +
                  'data-feed-id="' + escapeHtml(feed.id) + '" aria-pressed="' + (feed.enabled ? 'true' : 'false') + '">' +
                  '<span class="toggle-knob" aria-hidden="true"></span>' +
                  '<span>' + (feed.enabled ? 'Enabled' : 'Disabled') + '</span>' +
                '</button>' +
              '</td>' +
              '<td style="text-align:right;">' +
                '<button type="button" class="btn feed-edit-btn" data-feed-id="' + escapeHtml(feed.id) + '">Edit</button>' +
              '</td>' +
            '</tr>'
          );
        })
        .join('');

      const editingFeed = ADMIN_STATE.editingFeedId
        ? DATA.feeds.find(function (f) { return f.id === ADMIN_STATE.editingFeedId; })
        : null;

      const editPanelHtml = editingFeed
        ? '<section class="admin-edit-panel" aria-label="Edit feed source">' +
            '<div class="card-header" style="margin-bottom:0;">' +
              '<h2 class="card-title">Edit Feed Source: ' + escapeHtml(editingFeed.name) + '</h2>' +
              '<span class="badge badge-neutral mono">' + escapeHtml(editingFeed.id) + '</span>' +
            '</div>' +
            (ADMIN_STATE.feedError
              ? '<div class="error-banner" role="alert">' + escapeHtml(ADMIN_STATE.feedError) + '</div>'
              : '') +
            '<form id="admin-feed-edit-form">' +
              '<div class="admin-edit-grid">' +
                '<div class="field-group">' +
                  '<label class="field-label" for="admin-feed-url">Feed URL</label>' +
                  '<input id="admin-feed-url" class="input mono" type="text" value="' + escapeHtml(ADMIN_STATE.editUrl) + '" />' +
                '</div>' +
                '<div class="field-group">' +
                  '<label class="field-label" for="admin-feed-method">Access method</label>' +
                  '<select id="admin-feed-method" class="select">' +
                    ['REST API (JSON)', 'HTTPS JSON', 'HTTPS CSV.GZ', 'HTTPS STIX Bundle', 'HTTPS API'].map(function (opt) {
                      return '<option value="' + escapeHtml(opt) + '"' + (ADMIN_STATE.editAccessMethod === opt ? ' selected' : '') + '>' + escapeHtml(opt) + '</option>';
                    }).join('') +
                  '</select>' +
                '</div>' +
                '<div class="field-group">' +
                  '<label class="field-label" for="admin-feed-schedule">Schedule</label>' +
                  '<select id="admin-feed-schedule" class="select">' +
                    ['Every 15 minutes', 'Hourly', 'Every 2 hours', 'Every 6 hours', 'Daily 02:00 UTC', 'Weekly'].map(function (opt) {
                      return '<option value="' + escapeHtml(opt) + '"' + (ADMIN_STATE.editSchedule === opt ? ' selected' : '') + '>' + escapeHtml(opt) + '</option>';
                    }).join('') +
                  '</select>' +
                '</div>' +
              '</div>' +
              '<div style="display:flex; justify-content:space-between; align-items:center; gap:12px; margin-top:14px; flex-wrap:wrap;">' +
                '<span class="muted" style="font-size:12px;">Allowed HTTPS domains: <span class="mono">' + escapeHtml(DATA.allowedFeedDomains.join(', ')) + '</span></span>' +
                '<div style="display:flex; gap:8px;">' +
                  '<button id="admin-feed-cancel-btn" type="button" class="btn btn-ghost">Cancel</button>' +
                  '<button type="submit" class="btn btn-primary">Save</button>' +
                '</div>' +
              '</div>' +
            '</form>' +
          '</section>'
        : '<div class="card" style="padding:14px 18px;"><span class="muted" style="font-size:13px;">Click <strong>Edit</strong> on any feed row to configure its URL, access method, and collection schedule.</span></div>';

      tabContentHtml =
        '<section class="card" aria-label="Feed sources list">' +
          '<div class="card-header">' +
            '<h2 class="card-title">Feed Sources</h2>' +
            '<span class="badge badge-neutral">' + DATA.feeds.length + ' configured feeds</span>' +
          '</div>' +
          '<div style="overflow-x:auto;">' +
            '<table class="data-table">' +
              '<thead>' +
                '<tr>' +
                  '<th>Feed</th>' +
                  '<th>URL</th>' +
                  '<th>Access method</th>' +
                  '<th>Schedule</th>' +
                  '<th>Enabled</th>' +
                  '<th style="text-align:right;">Edit</th>' +
                '</tr>' +
              '</thead>' +
              '<tbody>' + feedRowsHtml + '</tbody>' +
            '</table>' +
          '</div>' +
        '</section>' +
        editPanelHtml;
    } else if (activeTab === 'roles') {
      const userRowsHtml = DATA.userDirectory
        .map(function (u) {
          const statusBadge = u.status === 'Active' ? 'badge-low' : 'badge-high';
          return (
            '<tr>' +
              '<td class="mono"><strong>' + escapeHtml(u.username) + '</strong></td>' +
              '<td>' +
                '<select class="select admin-role-select" data-username="' + escapeHtml(u.username) + '" style="max-width:240px; padding:6px 10px; font-size:13px;">' +
                  ['System Administrator', 'Security Analyst'].map(function (roleOpt) {
                    return '<option value="' + escapeHtml(roleOpt) + '"' + (u.roleTitle === roleOpt ? ' selected' : '') + '>' + escapeHtml(roleOpt) + '</option>';
                  }).join('') +
                '</select>' +
              '</td>' +
              '<td><span class="badge ' + statusBadge + '">' + escapeHtml(u.status) + '</span></td>' +
              '<td style="text-align:right;">' +
                '<button type="button" class="btn btn-primary admin-role-save-btn" data-username="' + escapeHtml(u.username) + '">Save</button>' +
              '</td>' +
            '</tr>'
          );
        })
        .join('');

      tabContentHtml =
        '<section class="card" aria-label="User roles management">' +
          '<div class="card-header">' +
            '<h2 class="card-title">User Roles</h2>' +
            '<span class="badge badge-neutral">' + DATA.userDirectory.length + ' accounts</span>' +
          '</div>' +
          (ADMIN_STATE.roleError
            ? '<div class="error-banner" role="alert" style="margin-bottom:14px;">' + escapeHtml(ADMIN_STATE.roleError) + '</div>'
            : '') +
          '<div style="overflow-x:auto;">' +
            '<table class="data-table">' +
              '<thead>' +
                '<tr>' +
                  '<th>Username</th>' +
                  '<th>Role</th>' +
                  '<th>Status</th>' +
                  '<th style="text-align:right;">Save</th>' +
                '</tr>' +
              '</thead>' +
              '<tbody>' + userRowsHtml + '</tbody>' +
            '</table>' +
          '</div>' +
        '</section>';
    } else {
      const uniqueUsers = ['All'];
      DATA.auditLog.forEach(function (entry) {
        if (uniqueUsers.indexOf(entry.actor) === -1) {
          uniqueUsers.push(entry.actor);
        }
      });

      const actionNeedle = ADMIN_STATE.auditAction.trim().toLowerCase();
      const filteredAudit = DATA.auditLog.filter(function (entry) {
        if (ADMIN_STATE.auditUser !== 'All' && entry.actor !== ADMIN_STATE.auditUser) {
          return false;
        }
        if (actionNeedle && entry.action.toLowerCase().indexOf(actionNeedle) === -1) {
          return false;
        }
        if (ADMIN_STATE.auditDate && entry.timestamp.slice(0, 10) !== ADMIN_STATE.auditDate) {
          return false;
        }
        return true;
      });

      const auditRowsHtml = filteredAudit.length
        ? filteredAudit
            .map(function (entry) {
              return (
                '<tr>' +
                  '<td class="mono">' + escapeHtml(entry.timestamp) + '</td>' +
                  '<td class="mono">' + escapeHtml(entry.actor) + '</td>' +
                  '<td>' + escapeHtml(entry.action) + '</td>' +
                '</tr>'
              );
            })
            .join('')
        : '<tr><td colspan="3" class="muted">No audit log entries match the selected filters.</td></tr>';

      tabContentHtml =
        '<section class="card" aria-label="Audit log">' +
          '<div class="card-header">' +
            '<h2 class="card-title">Audit Log</h2>' +
            '<span class="badge badge-neutral mono">' + filteredAudit.length + ' entr' + (filteredAudit.length === 1 ? 'y' : 'ies') + '</span>' +
          '</div>' +

          '<div class="audit-filter-grid">' +
            '<div class="field-group">' +
              '<label class="field-label" for="audit-filter-user">User</label>' +
              '<select id="audit-filter-user" class="select">' +
                uniqueUsers.map(function (u) {
                  return '<option value="' + escapeHtml(u) + '"' + (ADMIN_STATE.auditUser === u ? ' selected' : '') + '>' + escapeHtml(u === 'All' ? 'All users' : u) + '</option>';
                }).join('') +
              '</select>' +
            '</div>' +
            '<div class="field-group">' +
              '<label class="field-label" for="audit-filter-action">Action</label>' +
              '<input id="audit-filter-action" class="input" type="text" placeholder="Filter by action (e.g. Collect, Export, Failed login)" value="' + escapeHtml(ADMIN_STATE.auditAction) + '" />' +
            '</div>' +
            '<div class="field-group">' +
              '<label class="field-label" for="audit-filter-date">Date</label>' +
              '<input id="audit-filter-date" class="input" type="date" value="' + escapeHtml(ADMIN_STATE.auditDate) + '" />' +
            '</div>' +
            '<button id="audit-filter-reset" type="button" class="btn btn-ghost">Reset</button>' +
          '</div>' +

          '<div style="overflow-x:auto;">' +
            '<table class="data-table">' +
              '<thead>' +
                '<tr>' +
                  '<th>Timestamp</th>' +
                  '<th>User</th>' +
                  '<th>Action</th>' +
                '</tr>' +
              '</thead>' +
              '<tbody>' + auditRowsHtml + '</tbody>' +
            '</table>' +
          '</div>' +
        '</section>';
    }

    return (
      '<div class="page-header">' +
        '<div>' +
          '<h1 class="page-title">Administration</h1>' +
          '<p class="page-subtitle">Manage feed source allowlists, user role assignments, and audit history.</p>' +
        '</div>' +
        '<span class="badge badge-neutral">Administrator</span>' +
      '</div>' +

      '<div class="tabs-bar" role="tablist" aria-label="Administration tabs">' +
        '<button id="admin-tab-sources" type="button" role="tab" aria-selected="' + (activeTab === 'sources' ? 'true' : 'false') + '" class="tab-btn' + (activeTab === 'sources' ? ' active' : '') + '">Feed Sources</button>' +
        '<button id="admin-tab-roles" type="button" role="tab" aria-selected="' + (activeTab === 'roles' ? 'true' : 'false') + '" class="tab-btn' + (activeTab === 'roles' ? ' active' : '') + '">User Roles</button>' +
        '<button id="admin-tab-audit" type="button" role="tab" aria-selected="' + (activeTab === 'audit' ? 'true' : 'false') + '" class="tab-btn' + (activeTab === 'audit' ? ' active' : '') + '">Audit Log</button>' +
      '</div>' +

      tabContentHtml
    );
  }

  function bindAdminEvents() {
    const tabSources = document.getElementById('admin-tab-sources');
    const tabRoles = document.getElementById('admin-tab-roles');
    const tabAudit = document.getElementById('admin-tab-audit');

    if (tabSources) {
      tabSources.addEventListener('click', function () {
        ADMIN_STATE.activeTab = 'sources';
        render();
      });
    }
    if (tabRoles) {
      tabRoles.addEventListener('click', function () {
        ADMIN_STATE.activeTab = 'roles';
        ADMIN_STATE.roleError = '';
        render();
      });
    }
    if (tabAudit) {
      tabAudit.addEventListener('click', function () {
        ADMIN_STATE.activeTab = 'audit';
        render();
      });
    }

    /* Tab 1: Feed Sources events */
    document.querySelectorAll('.feed-enabled-toggle').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const feedId = btn.getAttribute('data-feed-id');
        const feed = DATA.feeds.find(function (f) { return f.id === feedId; });
        if (feed) {
          feed.enabled = !feed.enabled;
          render();
        }
      });
    });

    document.querySelectorAll('.feed-edit-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const feedId = btn.getAttribute('data-feed-id');
        const feed = DATA.feeds.find(function (f) { return f.id === feedId; });
        if (feed) {
          ADMIN_STATE.editingFeedId = feed.id;
          ADMIN_STATE.editUrl = feed.url;
          ADMIN_STATE.editAccessMethod = feed.accessMethod;
          ADMIN_STATE.editSchedule = feed.schedule;
          ADMIN_STATE.feedError = '';
          render();
        }
      });
    });

    const editForm = document.getElementById('admin-feed-edit-form');
    const cancelBtn = document.getElementById('admin-feed-cancel-btn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', function () {
        ADMIN_STATE.editingFeedId = null;
        ADMIN_STATE.feedError = '';
        render();
      });
    }
    if (editForm) {
      editForm.addEventListener('submit', function (event) {
        event.preventDefault();
        const urlEl = document.getElementById('admin-feed-url');
        const methodEl = document.getElementById('admin-feed-method');
        const scheduleEl = document.getElementById('admin-feed-schedule');

        ADMIN_STATE.editUrl = urlEl ? urlEl.value.trim() : '';
        ADMIN_STATE.editAccessMethod = methodEl ? methodEl.value : '';
        ADMIN_STATE.editSchedule = scheduleEl ? scheduleEl.value : '';

        if (!isAllowedFeedUrl(ADMIN_STATE.editUrl)) {
          ADMIN_STATE.feedError = 'URL is not on the allowlist or does not use HTTPS.';
          render();
          return;
        }

        const feed = DATA.feeds.find(function (f) { return f.id === ADMIN_STATE.editingFeedId; });
        if (feed) {
          feed.url = ADMIN_STATE.editUrl;
          feed.accessMethod = ADMIN_STATE.editAccessMethod;
          feed.schedule = ADMIN_STATE.editSchedule;
        }
        ADMIN_STATE.feedError = '';
        ADMIN_STATE.editingFeedId = null;
        render();
        showToast('Feed source updated.');
      });
    }

    /* Tab 2: User Roles events */
    document.querySelectorAll('.admin-role-save-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const username = btn.getAttribute('data-username');
        const selectEl = document.querySelector('.admin-role-select[data-username="' + username + '"]');
        const targetUser = DATA.userDirectory.find(function (u) { return u.username === username; });
        if (!targetUser || !selectEl) return;

        const nextRole = selectEl.value;
        const activeAdminsAfter = DATA.userDirectory.filter(function (u) {
          const effectiveRole = u.username === username ? nextRole : u.roleTitle;
          return u.status === 'Active' && effectiveRole === 'System Administrator';
        }).length;

        if (activeAdminsAfter === 0) {
          ADMIN_STATE.roleError = 'At least one active System Administrator must remain.';
          render();
          return;
        }

        targetUser.roleTitle = nextRole;
        ADMIN_STATE.roleError = '';
        render();
        showToast('User role saved.');
      });
    });

    /* Tab 3: Audit Log events */
    const auditUserEl = document.getElementById('audit-filter-user');
    const auditActionEl = document.getElementById('audit-filter-action');
    const auditDateEl = document.getElementById('audit-filter-date');
    const auditResetEl = document.getElementById('audit-filter-reset');

    if (auditUserEl) {
      auditUserEl.addEventListener('change', function () {
        ADMIN_STATE.auditUser = auditUserEl.value;
        render();
      });
    }
    if (auditActionEl) {
      auditActionEl.addEventListener('input', function () {
        ADMIN_STATE.auditAction = auditActionEl.value;
        const caret = auditActionEl.selectionStart;
        render();
        const nextInput = document.getElementById('audit-filter-action');
        if (nextInput) {
          nextInput.focus();
          if (typeof caret === 'number') {
            nextInput.setSelectionRange(caret, caret);
          }
        }
      });
    }
    if (auditDateEl) {
      auditDateEl.addEventListener('change', function () {
        ADMIN_STATE.auditDate = auditDateEl.value;
        render();
      });
    }
    if (auditResetEl) {
      auditResetEl.addEventListener('click', function () {
        ADMIN_STATE.auditUser = 'All';
        ADMIN_STATE.auditAction = '';
        ADMIN_STATE.auditDate = '';
        render();
      });
    }
  }

  /* ------------------------------------------------------------------------
     Main Render & Event Binding
     ------------------------------------------------------------------------ */
  function bindShellEvents() {
    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', function () {
        setCurrentUser(null);
        navigate('#/login');
      });
    }

    const searchForm = document.getElementById('global-search-form');
    const searchInput = document.getElementById('global-search-input');
    if (searchForm && searchInput) {
      searchForm.addEventListener('submit', function (event) {
        event.preventDefault();
        const query = searchInput.value.trim();
        SEARCH_STATE.query = query;
        SEARCH_STATE.lastUrlQuery = query || null;
        if (query) {
          navigate('#/search?q=' + encodeURIComponent(query));
        } else {
          navigate('#/search');
        }
      });
    }
  }

  function bindLoginEvents() {
    const form = document.getElementById('login-form');
    const usernameInput = document.getElementById('login-username');
    const errorArea = document.getElementById('login-error-area');
    if (!form || !usernameInput) return;

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      const rawUsername = usernameInput.value.trim();
      const username = rawUsername.toLowerCase();
      if (username !== 'analyst01' && username !== 'admin01') {
        if (errorArea) {
          errorArea.innerHTML =
            '<div class="error-banner">Invalid username or password, or the account is locked.</div>';
        }
        usernameInput.focus();
        return;
      }

      const matchedUser = DATA.users[username];
      setCurrentUser(matchedUser);
      navigate(matchedUser.isAdmin ? '#/feeds' : '#/overview');
    });
  }

  function render() {
    const appEl = document.getElementById('app');
    const user = getCurrentUser();
    const route = parseHash();
    const path = route.path;

    /* Default empty route */
    if (path === '/' || path === '') {
      navigate(user ? (user.isAdmin ? '#/feeds' : '#/overview') : '#/login');
      return;
    }

    /* Login route */
    if (path === '/login') {
      if (user) {
        navigate(user.isAdmin ? '#/feeds' : '#/overview');
        return;
      }
      appEl.innerHTML = renderLoginScreen('', '');
      bindLoginEvents();
      return;
    }

    /* Protected routes require login */
    if (!user) {
      navigate('#/login');
      return;
    }

    let activeNavId = 'overview';
    let contentHtml = '';

    if (path === '/overview') {
      activeNavId = 'overview';
      contentHtml = renderOverviewScreen();
    } else if (path === '/search') {
      activeNavId = 'search';
      const urlQuery = route.params.q !== undefined ? route.params.q : null;
      if (urlQuery !== SEARCH_STATE.lastUrlQuery) {
        SEARCH_STATE.lastUrlQuery = urlQuery;
        if (urlQuery !== null) {
          SEARCH_STATE.query = urlQuery;
        }
      }
      contentHtml = renderSearchScreen();
    } else if (path.indexOf('/record/') === 0) {
      activeNavId = 'search';
      const recordId = decodeURIComponent(path.slice('/record/'.length)) || 'CVE-2026-0001';
      contentHtml = renderRecordScreen(recordId);
    } else if (path === '/feeds') {
      if (!user.isAdmin) {
        navigate('#/overview');
        return;
      }
      activeNavId = 'feeds';
      contentHtml = renderFeedsScreen();
    } else if (path === '/admin') {
      if (!user.isAdmin) {
        navigate('#/overview');
        return;
      }
      activeNavId = 'admin';
      contentHtml = renderAdminScreen();
    } else {
      activeNavId = 'overview';
      contentHtml = renderSimplePage(
        'Page Not Found',
        'No route matched "' + path + '".',
        '#' + path,
        '<div class="card"><a href="#/overview" class="btn btn-primary">Go to Overview</a></div>'
      );
    }

    appEl.innerHTML = renderShell(user, activeNavId, route.params.q || '', contentHtml);
    bindShellEvents();
    if (path === '/overview') {
      bindOverviewEvents();
    } else if (path === '/search') {
      bindSearchEvents();
    } else if (path.indexOf('/record/') === 0) {
      const recordId = decodeURIComponent(path.slice('/record/'.length)) || 'CVE-2026-0001';
      bindRecordEvents(recordId, user);
    } else if (path === '/feeds') {
      bindFeedsEvents();
    } else if (path === '/admin') {
      bindAdminEvents();
    }
  }

  window.addEventListener('hashchange', render);
  window.addEventListener('DOMContentLoaded', render);

  /* Expose shared helpers for upcoming screen modules */
  window.TIFA_UI = {
    escapeHtml: escapeHtml,
    defangText: defangText,
    getPriorityBand: getPriorityBand,
    getFeedStatusClass: getFeedStatusClass,
    navigate: navigate
  };
})();
