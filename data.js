/* ==========================================================================
   TIFA – Threat Intelligence Feed Aggregator
   Canonical mock dataset (plain JS global for file:// compatibility)
   ========================================================================== */

window.TIFA_DATA = {
  appName: 'TIFA',
  appFullTitle: 'Threat Intelligence Feed Aggregator',
  footerText: 'TIFA – Threat Intelligence Feed Aggregator · Decision support only',

  /* Fake login accounts (analyst01 -> Analyst, admin01 -> Administrator) */
  users: {
    analyst01: {
      username: 'analyst01',
      role: 'Analyst',
      roleTitle: 'Security Analyst',
      status: 'Active',
      isAdmin: false
    },
    admin01: {
      username: 'admin01',
      role: 'Administrator',
      roleTitle: 'System Administrator',
      status: 'Active',
      isAdmin: true
    }
  },

  /* Navigation items (adminOnly hidden from Analyst sidebar) */
  navItems: [
    { id: 'overview', label: 'Overview', hash: '#/overview', adminOnly: false },
    { id: 'search', label: 'Search', hash: '#/search', adminOnly: false },
    { id: 'feeds', label: 'Feed Health', hash: '#/feeds', adminOnly: true },
    { id: 'admin', label: 'Administration', hash: '#/admin', adminOnly: true }
  ],

  /* Scoring model metadata */
  scoringModel: {
    modelVersion: 'vuln-v1.0',
    formula: '100 x (0.30 S + 0.30 E + 0.25 K + 0.10 R + 0.05 C)',
    weights: {
      cvss: 0.30,
      epss: 0.30,
      kev: 0.25,
      recency: 0.10,
      evidence: 0.05
    },
    priorityBands: {
      highMin: 70,
      mediumMin: 40,
      lowMin: 0
    }
  },

  /* Overview summary cards */
  summary: {
    newRecords24h: 1248,
    newKevEntries: 6,
    multiFeedIndicators: 93,
    quarantinedRecords: 14
  },

  /* Vulnerabilities (consistent across Overview, Search, Record Detail) */
  vulnerabilities: [
    {
      id: 'CVE-2026-0001',
      recordType: 'Vulnerability',
      cvss: 9.8,
      epss: 0.92,
      kev: true,
      sources: ['NVD', 'CISA KEV', 'FIRST EPSS'],
      score: 96,
      priority: 'High',
      published: '2026-11-28',
      ageDays: 10,
      nvdStatus: 'Analyzed',
      factorContributions: {
        cvss: 29.4,
        epss: 27.6,
        kev: 25.0,
        recency: 9.3,
        evidence: 5.0
      },
      provenance: [
        {
          feed: 'NVD',
          firstSeen: '2026-11-28',
          lastSeen: '2026-12-06',
          originalId: 'CVE-2026-0001'
        },
        {
          feed: 'CISA KEV',
          firstSeen: '2026-11-28',
          lastSeen: '2026-12-06',
          originalId: 'CVE-2026-0001'
        },
        {
          feed: 'FIRST EPSS',
          firstSeen: '2026-11-29',
          lastSeen: '2026-12-07',
          originalId: 'CVE-2026-0001'
        }
      ],
      relationships: [
        {
          target: 'T1190 Exploit Public-Facing Application',
          targetType: 'ATT&CK technique',
          method: 'rule-derived',
          provenanceClass: 'inference',
          rule: 'R-KW01',
          evidence: 'description matches technique keywords'
        },
        {
          target: 'KEV listing',
          targetType: 'enrichment',
          method: 'exact match',
          provenanceClass: 'feed',
          rule: null,
          evidence: 'same CVE identifier'
        },
        {
          target: 'hxxp://bad-example[.]test/a.exe',
          targetType: 'URL indicator',
          method: 'source-declared',
          provenanceClass: 'feed',
          rule: null,
          evidence: 'ThreatFox references this CVE'
        }
      ],
      rawContent: 'id=CVE-2026-0001 cvss=9.8 epss=0.92 kev=Yes nvd_status=Analyzed published=2026-11-28 ref=hxxp://bad-example[.]test/a.exe'
    },
    {
      id: 'CVE-2026-0002',
      recordType: 'Vulnerability',
      cvss: 8.1,
      epss: 0.74,
      kev: true,
      sources: ['NVD', 'CISA KEV', 'FIRST EPSS'],
      score: 84,
      priority: 'High',
      published: '2026-11-08',
      ageDays: 30,
      nvdStatus: 'Analyzed',
      factorContributions: {
        cvss: 24.3,
        epss: 22.2,
        kev: 25.0,
        recency: 7.9,
        evidence: 5.0
      },
      provenance: [
        {
          feed: 'NVD',
          firstSeen: '2026-11-08',
          lastSeen: '2026-12-06',
          originalId: 'CVE-2026-0002'
        },
        {
          feed: 'CISA KEV',
          firstSeen: '2026-11-10',
          lastSeen: '2026-12-06',
          originalId: 'CVE-2026-0002'
        },
        {
          feed: 'FIRST EPSS',
          firstSeen: '2026-11-09',
          lastSeen: '2026-12-07',
          originalId: 'CVE-2026-0002'
        }
      ],
      relationships: [],
      rawContent: 'id=CVE-2026-0002 cvss=8.1 epss=0.74 kev=Yes nvd_status=Analyzed age_days=30'
    },
    {
      id: 'CVE-2026-0003',
      recordType: 'Vulnerability',
      cvss: 9.1,
      epss: 0.35,
      kev: false,
      sources: ['NVD', 'FIRST EPSS'],
      score: 49,
      priority: 'Medium',
      published: '2026-11-18',
      ageDays: 20,
      nvdStatus: 'Undergoing Analysis',
      factorContributions: {
        cvss: 27.3,
        epss: 10.5,
        kev: 0.0,
        recency: 8.6,
        evidence: 3.0
      },
      provenance: [
        {
          feed: 'NVD',
          firstSeen: '2026-11-18',
          lastSeen: '2026-12-06',
          originalId: 'CVE-2026-0003'
        },
        {
          feed: 'FIRST EPSS',
          firstSeen: '2026-11-19',
          lastSeen: '2026-12-07',
          originalId: 'CVE-2026-0003'
        }
      ],
      relationships: [],
      rawContent: 'id=CVE-2026-0003 cvss=9.1 epss=0.35 kev=No nvd_status="Undergoing Analysis" age_days=20'
    },
    {
      id: 'CVE-2026-0004',
      recordType: 'Vulnerability',
      cvss: 7.5,
      epss: 0.12,
      kev: false,
      sources: ['NVD', 'FIRST EPSS'],
      score: 37,
      priority: 'Low',
      published: '2026-10-09',
      ageDays: 60,
      nvdStatus: 'Analyzed',
      factorContributions: {
        cvss: 22.5,
        epss: 3.6,
        kev: 0.0,
        recency: 6.3,
        evidence: 5.0
      },
      provenance: [
        {
          feed: 'NVD',
          firstSeen: '2026-10-09',
          lastSeen: '2026-12-05',
          originalId: 'CVE-2026-0004'
        },
        {
          feed: 'FIRST EPSS',
          firstSeen: '2026-10-10',
          lastSeen: '2026-12-07',
          originalId: 'CVE-2026-0004'
        }
      ],
      relationships: [],
      rawContent: 'id=CVE-2026-0004 cvss=7.5 epss=0.12 kev=No nvd_status=Analyzed age_days=60'
    }
  ],

  /* Threat Indicators */
  indicators: [
    {
      id: 'IND-001',
      value: 'hxxp://bad-example[.]test/a.exe',
      type: 'URL',
      sources: ['URLhaus', 'ThreatFox'],
      score: 78,
      priority: 'High',
      lastSeen: '2026-12-07',
      relatedCve: 'CVE-2026-0001'
    },
    {
      id: 'IND-002',
      value: 'bad-example[.]test',
      type: 'Domain',
      sources: ['ThreatFox'],
      score: 55,
      priority: 'Medium',
      lastSeen: '2026-12-05',
      relatedCve: null
    },
    {
      id: 'IND-003',
      value: '203.0.113.45',
      type: 'IP',
      sources: ['URLhaus'],
      score: 31,
      priority: 'Low',
      lastSeen: '2026-11-28',
      relatedCve: null
    }
  ],

  /* Allowlisted feed domains (Administration screen) */
  allowedFeedDomains: [
    'nvd.nist.gov',
    'cisa.gov',
    'epss.cyentia.com',
    'api.first.org',
    'epss.empiricalsecurity.com',
    'github.com',
    'abuse.ch'
  ],

  /* Feed Health & Status */
  feeds: [
    {
      id: 'nvd',
      name: 'NVD',
      status: 'OK',
      lastSuccess: '2026-12-08',
      lastAttempt: '2026-12-08 08:00',
      failureInfo: '—',
      note: 'Healthy',
      url: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
      accessMethod: 'REST API (JSON)',
      schedule: 'Every 2 hours',
      enabled: true
    },
    {
      id: 'cisa-kev',
      name: 'CISA KEV',
      status: 'OK',
      lastSuccess: '2026-12-08',
      lastAttempt: '2026-12-08 08:00',
      failureInfo: '—',
      note: 'Healthy',
      url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      accessMethod: 'HTTPS JSON',
      schedule: 'Every 6 hours',
      enabled: true
    },
    {
      id: 'first-epss',
      name: 'FIRST EPSS',
      status: 'OK',
      lastSuccess: '2026-12-08',
      lastAttempt: '2026-12-08 08:00',
      failureInfo: '—',
      note: 'Healthy',
      url: 'https://epss.cyentia.com/epss_scores-current.csv.gz',
      accessMethod: 'HTTPS CSV.GZ',
      schedule: 'Daily 02:00 UTC',
      enabled: true
    },
    {
      id: 'mitre-attack',
      name: 'MITRE ATT&CK',
      status: 'Outdated',
      lastSuccess: '2026-11-20',
      lastAttempt: '2026-12-08 06:00',
      failureInfo: 'Last success 2026-11-20',
      note: 'Last success 2026-11-20',
      url: 'https://github.com/mitre-attack/attack-stix-data/releases/latest',
      accessMethod: 'HTTPS STIX Bundle',
      schedule: 'Weekly',
      enabled: true
    },
    {
      id: 'urlhaus',
      name: 'URLhaus',
      status: 'OK',
      lastSuccess: '2026-12-08',
      lastAttempt: '2026-12-08 07:40',
      failureInfo: '—',
      note: 'Healthy',
      url: 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
      accessMethod: 'HTTPS API',
      schedule: 'Hourly',
      enabled: true
    },
    {
      id: 'threatfox',
      name: 'ThreatFox',
      status: 'Failed',
      lastSuccess: '2026-12-07',
      lastAttempt: '2026-12-08 08:12',
      failureInfo: 'HTTP timeout',
      note: 'HTTP timeout',
      url: 'https://threatfox-api.abuse.ch/api/v1/',
      accessMethod: 'HTTPS API',
      schedule: 'Hourly',
      enabled: true
    }
  ],

  /* ATT&CK Technique Counts (T1190 high, T1059, T1566, T1105 decreasing) */
  attackCounts: [
    { id: 'T1190', name: 'Exploit Public-Facing Application', count: 48 },
    { id: 'T1059', name: 'Command and Scripting Interpreter', count: 31 },
    { id: 'T1566', name: 'Phishing', count: 22 },
    { id: 'T1105', name: 'Ingress Tool Transfer', count: 14 }
  ],

  /* Quarantine records */
  quarantine: [
    {
      id: 'Q-001',
      time: '2026-12-08 08:12',
      feed: 'ThreatFox',
      rawValue: '999.1.2.3',
      reason: 'Invalid IPv4 address',
      status: 'Pending review'
    },
    {
      id: 'Q-002',
      time: '2026-12-08 07:40',
      feed: 'URLhaus',
      rawValue: 'hxxp://[bad-example]/x',
      reason: 'Malformed URL',
      status: 'Pending review'
    },
    {
      id: 'Q-003',
      time: '2026-12-08 06:15',
      feed: 'NVD',
      rawValue: 'CVE-26-12',
      reason: 'Invalid CVE identifier',
      status: 'Pending review'
    }
  ],

  /* User management directory (Administration screen) */
  userDirectory: [
    {
      username: 'admin01',
      roleTitle: 'System Administrator',
      status: 'Active'
    },
    {
      username: 'analyst01',
      roleTitle: 'Security Analyst',
      status: 'Active'
    },
    {
      username: 'analyst02',
      roleTitle: 'Security Analyst',
      status: 'Locked'
    }
  ],

  /* Audit log (Administration screen) */
  auditLog: [
    {
      timestamp: '2026-12-08 08:12',
      actor: 'admin01',
      action: 'Collect now ThreatFox'
    },
    {
      timestamp: '2026-12-08 07:40',
      actor: 'admin01',
      action: 'Changed schedule URLhaus'
    },
    {
      timestamp: '2026-12-07 21:30',
      actor: 'analyst01',
      action: 'Exported STIX 2.1 CVE-2026-0001'
    },
    {
      timestamp: '2026-12-07 09:02',
      actor: 'analyst02',
      action: 'Failed login'
    }
  ]
};
