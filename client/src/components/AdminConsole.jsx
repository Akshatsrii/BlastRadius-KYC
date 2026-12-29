import { useState } from 'react';
import TasksPanel from './TasksPanel';
import PolicyRagPanel from './PolicyRagPanel';
import AuditPanel from './AuditPanel';
import TelemetryPanel from './TelemetryPanel';
import AgentPanel from './AgentPanel';
import MfaPanel from './MfaPanel';
import CompliancePanel from './CompliancePanel';

function computeGraphPreview(selectedGraph, simulation, cutEdges, fallbackEmp) {
  if (!selectedGraph) {
    return {
      root: fallbackEmp?._id || 'No Account',
      rootRisk: fallbackEmp?.risk ?? 0,
      edges: [],
      reachableRecords: 0,
      blastScore: 0,
      severity: 'low',
    };
  }
  const cutSet = new Set((cutEdges || []).map((e) => `${e.from}->${e.to}`));
  const edges = (selectedGraph.edges || []).filter((e) => e.from === selectedGraph.root).slice(0, 4);
  const effectiveRecords = simulation
    ? simulation.simulatedRecords
    : selectedGraph.totalExposedRecords || 0;
  return {
    root: selectedGraph.root,
    rootRisk: selectedGraph.scanRisk ?? fallbackEmp?.risk ?? 0,
    edges: edges.map((e, idx) => ({
      ...e,
      isCut: cutSet.has(`${e.from}->${e.to}`),
      label: e.to.replace(/^(mail:|drive:|vault:|tickets:|crm:)/, '').replace(/-/g, ' '),
      weightLabel: e.weight ?? (idx === 0 ? 0.9 : idx === 1 ? 0.7 : 0.8),
    })),
    reachableRecords: effectiveRecords,
    baselineRecords: selectedGraph.totalExposedRecords || 0,
    blastScore: simulation?.simulatedBlastScore ?? selectedGraph.blastScore ?? 0,
    severity: (selectedGraph.scanRisk ?? fallbackEmp?.risk ?? 0) >= 15 ? 'High' : 'Moderate',
  };
}

/**
 * Bank-grade Admin SOC Console matching the BlastRadius Admin mockup.
 */
export default function AdminConsole({
  auth,
  rows,
  adminUsers = [],
  autoSync = true,
  onToggleAutoSync,
  tasks,
  taskStatus,
  compliance,
  auditVerify,
  auditProof,
  auditLogs,
  auditAlerts,
  health,
  metrics,
  cacheStatus,
  selectedGraph,
  simulation,
  cutEdges,
  selectedHistory,
  draftResult,
  ragQuery,
  setRagQuery,
  ragMatches,
  edgeTo,
  setEdgeTo,
  edgeRecords,
  setEdgeRecords,
  tab,
  setTab,
  search,
  setSearch,
  loading,
  error,
  onLogout,
  onRefresh,
  onInspectGraph,
  onInspectHistory,
  onToggleEdgeCut,
  onSimulateOptimal,
  onClearSimulation,
  onRevokeEdge,
  onAddEdge,
  onStatusFilter,
  onApprove,
  onCoApprove,
  onReject,
  onDraft,
  onRagSearch,
  onMfaEnabled,
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [riskFilter, setRiskFilter] = useState('all');
  const [timeWindow, setTimeWindow] = useState('7d');
  const [zoomPct, setZoomPct] = useState(100);
  const [showDocs, setShowDocs] = useState(false);
  const [hoverPoint, setHoverPoint] = useState(null);
  const [userFilter, setUserFilter] = useState('all');

  const filteredRows = rows.filter((r) => {
    const q = search.trim().toLowerCase();
    const matchesSearch =
      !q || r._id.toLowerCase().includes(q) || r.findings.some((f) => f.type.toLowerCase().includes(q));
    if (!matchesSearch) return false;
    if (riskFilter === 'high') return r.risk >= 15;
    if (riskFilter === 'med') return r.risk > 0 && r.risk < 15;
    if (riskFilter === 'clean') return r.risk === 0;
    return true;
  });

  const highRiskCount = rows.filter((r) => r.risk >= 15).length;
  const medRiskCount = rows.filter((r) => r.risk > 0 && r.risk < 15).length;
  const cleanCount = rows.filter((r) => r.risk === 0).length;
  const totalScanned = rows.length || 1;
  const pctHigh = +((highRiskCount / totalScanned) * 100).toFixed(1);
  const pctMed = +((medRiskCount / totalScanned) * 100).toFixed(1);
  const pctClean = +((cleanCount / totalScanned) * 100).toFixed(1);

  const fallbackEmp = rows[0] || { _id: 'No Account', risk: 0 };
  const graphView = computeGraphPreview(selectedGraph, simulation, cutEdges, fallbackEmp);
  const timelineItems = (selectedHistory?.history || []).slice(-7);
  const chartPoints =
    timelineItems.length > 0
      ? timelineItems.map((h, i) => ({
          label: new Date(h.createdAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
          risk: Number(h.risk) || 0,
          idx: i,
        }))
      : [{ label: 'Today', risk: fallbackEmp.risk || 0, idx: 0 }];

  const maxChartY = Math.max(30, ...chartPoints.map((p) => p.risk));
  const chartCoords = chartPoints.map((pt, i) => {
    const x = chartPoints.length === 1 ? 150 : 28 + (i / (chartPoints.length - 1)) * 252;
    const y = 92 - (pt.risk / maxChartY) * 76;
    return { ...pt, x, y };
  });
  const linePath = chartCoords
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');
  const areaPath =
    chartCoords.length > 0
      ? `${linePath} L ${chartCoords[chartCoords.length - 1].x.toFixed(1)} 96 L ${chartCoords[0].x.toFixed(1)} 96 Z`
      : '';

  const reductionPct =
    simulation && graphView.baselineRecords > 0
      ? (((graphView.baselineRecords - simulation.simulatedRecords) / graphView.baselineRecords) * 100).toFixed(1)
      : '0.0';

  const primaryTabs = [
    { id: 'exposure', label: 'Exposure & Blast Graph' },
    { id: 'tasks', label: `Approvals (${tasks.length})` },
    { id: 'rag', label: 'Policy RAG' },
    { id: 'compliance', label: 'Compliance Posture' },
    { id: 'audit', label: 'Audit Log' },
    { id: 'telemetry', label: 'SRE Telemetry' },
    { id: 'agent', label: 'AI Triage Agent' },
    { id: 'users', label: `Users & KYC (${adminUsers.length})` },
  ];

  const filteredUsers = adminUsers.filter((u) => {
    if (userFilter === 'online' && !u.online) return false;
    if (userFilter === 'digilocker' && !u.digilockerVerified) return false;
    if (userFilter === 'verified' && u.kycStatus !== 'verified') return false;
    if (userFilter === 'flagged' && u.kycStatus !== 'flagged') return false;
    if (!search.trim()) return true;
    const q = search.trim().toLowerCase();
    return (
      u.username?.toLowerCase().includes(q) ||
      u.fullName?.toLowerCase().includes(q) ||
      u.email?.toLowerCase().includes(q) ||
      u.bankName?.toLowerCase().includes(q) ||
      u.kycStatus?.toLowerCase().includes(q)
    );
  });

  const onlineUsersCount = adminUsers.filter((u) => u.online).length;
  const digiVerifiedCount = adminUsers.filter((u) => u.digilockerVerified).length;
  const fullKycVerifiedCount = adminUsers.filter((u) => u.kycStatus === 'verified').length;
  const flaggedUsersCount = adminUsers.filter((u) => u.kycStatus === 'flagged').length;

  return (
    <div className="adm-shell">
      <img src="/assets/admin-header-wave.jpg" alt="" aria-hidden="true" className="adm-header-wave" />

      <header className="adm-topbar">
        <div className="adm-brand">
          <img src="/assets/logo-b.png" alt="BlastRadius logo" className="soc-logo-img" />
          <div className="soc-brand-divider" />
          <div>
            <div className="adm-brand-title">
              BlastRadius <span className="text-orange">KYC</span>
            </div>
            <div className="adm-brand-sub">Pre-Breach DSPM for Indian Banking</div>
          </div>
        </div>

        <div className="adm-top-right">
          <span className="adm-live-pill">
            <i className="live-dot" /> Live
          </span>
          <span className="adm-top-sep" />
          <span className="adm-db-pill">
            <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8">
              <ellipse cx="10" cy="5" rx="6" ry="2.5" />
              <path d="M4 5v10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5V5M4 10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5" />
            </svg>
            {(health?.database || 'neon-postgres').toUpperCase()}
          </span>
          <span className="adm-top-sep" />
          <button
            type="button"
            className="adm-bell-btn"
            onClick={() => setTab('tasks')}
            aria-label="Pending approvals"
            title="View pending approvals"
          >
            <svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8">
              <path d="M15 8a5 5 0 0 0-10 0c0 4.5-2 5.5-2 5.5h14s-2-1-2-5.5Z" />
              <path d="M8.5 16a1.8 1.8 0 0 0 3 0" />
            </svg>
            {tasks.length > 0 && <span className="adm-bell-badge">{tasks.length}</span>}
          </button>
          <span className="adm-top-sep" />
          <div className="adm-user-wrap">
            <button
              type="button"
              className="adm-user-btn"
              onClick={() => setMenuOpen((v) => !v)}
              aria-expanded={menuOpen}
            >
              <span className="soc-avatar">{(auth.fullName || auth.username || 'A')[0].toUpperCase()}</span>
              <span className="adm-user-meta">
                <strong>{auth.fullName || auth.username}</strong>
                <small>Security Admin &bull; {onlineUsersCount} Online</small>
              </span>
              <span aria-hidden="true">▾</span>
            </button>
            {menuOpen && (
              <div className="soc-user-menu">
                <button
                  type="button"
                  className="soc-logout-link"
                  onClick={() => {
                    setMenuOpen(false);
                    onLogout();
                  }}
                >
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="adm-body">
        <aside className="adm-sidebar" aria-label="Admin navigation">
          <div className="adm-nav-group">
            <button
              type="button"
              className={`adm-nav-item ${tab === 'exposure' ? 'active' : ''}`}
              onClick={() => setTab('exposure')}
            >
              <span>Exposure &amp; Blast Graph</span>
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'tasks' ? 'active' : ''}`}
              onClick={() => setTab('tasks')}
            >
              <span>Approvals</span>
              {tasks.length > 0 && <span className="adm-nav-badge">{tasks.length}</span>}
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'rag' ? 'active' : ''}`}
              onClick={() => setTab('rag')}
            >
              <span>Policy RAG</span>
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'compliance' ? 'active' : ''}`}
              onClick={() => setTab('compliance')}
            >
              <span>Compliance Posture</span>
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'audit' ? 'active' : ''}`}
              onClick={() => setTab('audit')}
            >
              <span>Audit Log</span>
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'telemetry' ? 'active' : ''}`}
              onClick={() => setTab('telemetry')}
            >
              <span>SRE Telemetry</span>
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'agent' ? 'active' : ''}`}
              onClick={() => setTab('agent')}
            >
              <span>AI Triage Agent</span>
            </button>

            <div className="adm-nav-section-lbl">OPERATIONS</div>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'users' ? 'active' : ''}`}
              onClick={() => setTab('users')}
            >
              <span>Users &amp; Access</span>
              {adminUsers.length > 0 && <span className="adm-nav-badge">{adminUsers.length}</span>}
            </button>
            <button
              type="button"
              className={`adm-nav-item ${tab === 'security' ? 'active' : ''}`}
              onClick={() => setTab('security')}
            >
              <span>Security Settings</span>
            </button>
            <button type="button" className="adm-nav-item" onClick={() => setShowDocs((d) => !d)}>
              <span>Help &amp; Docs</span>
            </button>
          </div>

          <div className="adm-sidebar-footer">
            <img
              src="/assets/admin-sidebar-wave.jpg"
              alt=""
              aria-hidden="true"
              className="adm-sidebar-wave"
            />
            <div className="adm-zero-overlay">
              <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="#fff" strokeWidth="2">
                <path d="M12 2.5 4.5 5.6v5.7c0 4.9 3.2 9.4 7.5 10.7 4.3-1.3 7.5-5.8 7.5-10.7V5.6L12 2.5Z" />
                <path d="m8.8 12.1 2.2 2.2 4.2-4.3" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <div>
                <strong>Zero-PII by Design</strong>
                <span>Detect &bull; Simulate &bull; Remediate</span>
              </div>
            </div>
          </div>
        </aside>

        <main className="adm-main">
          <div className="adm-head-row">
            <div>
              <h1 className="adm-hero-title">BlastRadius KYC Console</h1>
              <p className="adm-hero-sub">
                Admin: <b>{auth.username}</b> &bull; Risk Cache: <b>{cacheStatus || 'MISS'}</b> &bull; Policy Chunks:{' '}
                <b>{health?.policyChunks ?? 0}</b> &bull; p95: <b>{metrics?.latencyMs?.p95 ?? 0}ms</b>
              </p>
            </div>
            <div className="adm-head-actions">
              {onToggleAutoSync && (
                <button
                  type="button"
                  className={`adm-outline-btn adm-sync-btn ${autoSync ? 'active' : ''}`}
                  onClick={onToggleAutoSync}
                  title="Poll live user logins, KYC submissions, and risk scores every 10 seconds"
                >
                  <i className={autoSync ? 'live-dot' : 'offline-dot'} />{' '}
                  {autoSync ? 'Auto-Sync: ON' : 'Auto-Sync: OFF'}
                </button>
              )}
              <button type="button" className="adm-outline-btn" disabled={loading} onClick={onRefresh}>
                ↻ {loading ? 'Refreshing...' : 'Refresh'}
              </button>
              <button type="button" className="adm-outline-btn" onClick={onLogout}>
                ↪ Logout
              </button>
            </div>
          </div>

          {showDocs && (
            <div className="soc-card adm-docs-banner">
              <div>
                <strong>Zero-PII Banking Architecture:</strong> Raw mail text &amp; OCR image buffers are discarded
                immediately after in-memory scanning. Only salted HMAC tokens, masked finding counts, BFS access paths,
                and Merkle-anchored SHA-256 audit chains persist in Neon Postgres.
              </div>
              <button type="button" className="soc-link-btn" onClick={() => setShowDocs(false)}>
                Close ✕
              </button>
            </div>
          )}

          {/* 5 KPI CARDS ROW */}
          <section className="adm-kpi-5">
            <div className="adm-kpi-card">
              <span className="adm-kpi-ico adm-ico-orange">👥</span>
              <div>
                <div className="adm-kpi-lbl">Monitored Accounts</div>
                <strong className="adm-kpi-num">{rows.length}</strong>
                <div className="soc-muted" style={{ fontSize: '0.72rem' }}>
                  {adminUsers.length} registered &bull; {digiVerifiedCount} DigiLocker
                </div>
              </div>
            </div>

            <div className="adm-kpi-card">
              <span className="adm-kpi-ico adm-ico-red">▲</span>
              <div>
                <div className="adm-kpi-lbl">High Risk (≥15)</div>
                <strong className="adm-kpi-num danger">{highRiskCount}</strong>
              </div>
            </div>

            <div className="adm-kpi-card">
              <span className="adm-kpi-ico adm-ico-amber">🕒</span>
              <div>
                <div className="adm-kpi-lbl">Pending Approvals</div>
                <strong className="adm-kpi-num warn">{tasks.length}</strong>
              </div>
            </div>

            <div className="adm-kpi-card">
              <span className="adm-kpi-ico adm-ico-blue">🛡</span>
              <div>
                <div className="adm-kpi-lbl">Compliance Posture</div>
                <strong className={`adm-kpi-num ${compliance?.grade === 'A' ? 'ok' : 'danger'}`}>
                  {compliance ? `${compliance.score}% (${compliance.grade})` : '—'}
                </strong>
              </div>
            </div>

            <div className="adm-kpi-card">
              <span className="adm-kpi-ico adm-ico-green">✓</span>
              <div>
                <div className="adm-kpi-lbl">HMAC Audit Chain</div>
                <strong className={`adm-kpi-num sm ${auditVerify?.firstBadIndex === -1 ? 'ok' : 'danger'}`}>
                  {auditVerify
                    ? auditVerify.firstBadIndex === -1
                      ? `INTACT (${auditVerify.entries})`
                      : `TAMPERED #${auditVerify.firstBadIndex}`
                    : '—'}
                </strong>
              </div>
            </div>
          </section>

          {/* FLEET EXPOSURE BREAKDOWN BAR */}
          <section className="adm-fleet-card">
            <div className="adm-fleet-head">
              <strong>
                <span className="text-orange">◈</span> Fleet Exposure Breakdown
              </strong>
              <span>
                {highRiskCount} Critical &bull; {medRiskCount} Moderate &bull; {cleanCount} Clean
              </span>
            </div>
            <div className="adm-fleet-bar">
              {highRiskCount > 0 && (
                <div className="adm-seg adm-seg-red" style={{ width: `${pctHigh}%` }}>
                  {pctHigh}%
                </div>
              )}
              {medRiskCount > 0 && (
                <div className="adm-seg adm-seg-amber" style={{ width: `${pctMed}%` }}>
                  {pctMed}%
                </div>
              )}
              {(cleanCount > 0 || rows.length === 0) && (
                <div className="adm-seg adm-seg-green" style={{ width: `${rows.length === 0 ? 100 : pctClean}%` }}>
                  {rows.length === 0 ? '100%' : `${pctClean}%`}
                </div>
              )}
            </div>
          </section>

          {/* 7 HORIZONTAL TABS */}
          <nav className="adm-tabs-row" aria-label="Admin sections">
            {primaryTabs.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`adm-tab-pill ${tab === t.id ? 'active' : ''}`}
                onClick={() => setTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </nav>

          {error && <p className="soc-alert-err" role="alert">{error}</p>}

          {tab === 'exposure' && (
            <>
              <div className="adm-filter-bar">
                <div className="adm-search-box">
                  <span aria-hidden="true">🔍</span>
                  <input
                    type="search"
                    placeholder="Filter by employeeId or finding (e.g. PAN, PASSWORD, API_SECRET)..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </div>
                <select
                  aria-label="Filter by risk severity"
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                  className="adm-filter-select"
                >
                  <option value="all">Risk: All</option>
                  <option value="high">Risk: High (≥15)</option>
                  <option value="med">Risk: Moderate</option>
                  <option value="clean">Risk: Clean</option>
                </select>
                <select
                  aria-label="Select timeframe"
                  value={timeWindow}
                  onChange={(e) => setTimeWindow(e.target.value)}
                  className="adm-filter-select"
                >
                  <option value="7d">Last 7 Days</option>
                  <option value="24h">Last 24 Hours</option>
                  <option value="all">All Time</option>
                </select>
              </div>

              {/* 2-COLUMN MOCKUP GRAPH + SIMULATOR + TIMELINE */}
              <div className="adm-exposure-grid">
                <section className="soc-card adm-graph-panel">
                  <div className="adm-card-head">
                    <div>
                      <h3>
                        <span className="text-orange">☍</span> Blast Radius Graph
                      </h3>
                      <p>Data reachability &amp; downstream exposure (BFS)</p>
                    </div>
                    <div className="adm-zoom-bar">
                      <button
                        type="button"
                        className="adm-zoom-btn"
                        onClick={() => setZoomPct((z) => Math.max(80, z - 10))}
                        aria-label="Zoom out"
                      >
                        −
                      </button>
                      <span>{zoomPct}%</span>
                      <button
                        type="button"
                        className="adm-zoom-btn"
                        onClick={() => setZoomPct((z) => Math.min(120, z + 10))}
                        aria-label="Zoom in"
                      >
                        +
                      </button>
                    </div>
                  </div>

                  <div className="adm-flow-canvas">
                    <svg
                      viewBox="0 0 640 240"
                      className="adm-flow-svg"
                      style={{ transform: `scale(${zoomPct / 100})` }}
                    >
                      {/* Edges from root to target boxes & customer records */}
                      {(graphView.edges.length > 0
                        ? graphView.edges
                        : [
                            { from: graphView.root, to: 'Mailbox', label: 'Mailbox', records: 12400, weightLabel: 0.9 },
                            { from: graphView.root, to: 'Shared Drive', label: 'Shared Drive', records: 8700, weightLabel: 0.7 },
                            { from: graphView.root, to: 'KYC Vault', label: 'KYC Vault', records: 3200, weightLabel: 0.8 },
                          ]
                      )
                        .slice(0, 3)
                        .map((edge, idx) => {
                          const targetY = idx === 0 ? 48 : idx === 1 ? 120 : 192;
                          return (
                            <g key={`${edge.to}-${idx}`} className="adm-flow-edge-group" onClick={() => selectedGraph && onToggleEdgeCut(edge)}>
                              <path
                                d={`M 148 120 C 215 120, 225 ${targetY}, 310 ${targetY}`}
                                fill="none"
                                stroke={edge.isCut ? '#dc2626' : '#f97316'}
                                strokeWidth={edge.isCut ? '2.5' : '2'}
                                strokeDasharray={edge.isCut ? '5 4' : undefined}
                              />
                              <path
                                d={`M 438 ${targetY} C 470 ${targetY}, 480 120, 505 120`}
                                fill="none"
                                stroke={edge.isCut ? '#cbd5e1' : '#a855f7'}
                                strokeWidth="1.8"
                                strokeDasharray={edge.isCut ? '4 4' : undefined}
                              />
                              <rect x="208" y={(120 + targetY) / 2 - 11} width="54" height="20" rx="10" fill="#fff" stroke="#fed7aa" />
                              <text x="235" y={(120 + targetY) / 2 + 3} textAnchor="middle" fontSize="10" fontWeight="700" fill="#c2410c">
                                w = {edge.weightLabel}
                              </text>

                              <g className="graph-node-group" opacity={edge.isCut ? 0.45 : 1}>
                                <rect x="310" y={targetY - 24} width="128" height="48" rx="10" fill="#eff6ff" stroke="#60a5fa" strokeWidth="1.5" />
                                <text x="374" y={targetY - 3} textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
                                  {edge.label.slice(0, 15)}
                                </text>
                                <text x="374" y={targetY + 13} textAnchor="middle" fontSize="10.5" fill="#475569">
                                  {Number(edge.records || 0).toLocaleString()} records
                                </text>
                              </g>
                            </g>
                          );
                        })}

                      {/* Root employee node */}
                      <g className="graph-node-group">
                        <rect x="18" y="88" width="130" height="64" rx="12" fill="#fff7ed" stroke="#f97316" strokeWidth="1.8" />
                        <text x="83" y="114" textAnchor="middle" fontSize="13" fontWeight="800" fill="#0f172a">
                          {graphView.root}
                        </text>
                        <text x="83" y="134" textAnchor="middle" fontSize="11" fontWeight="700" fill="#ea580c">
                          Risk: {graphView.rootRisk} ({graphView.severity})
                        </text>
                      </g>

                      {/* Right Customer Records aggregate node */}
                      <g className="graph-node-group">
                        <rect x="505" y="86" width="122" height="68" rx="12" fill="#fff1f2" stroke="#f43f5e" strokeWidth="1.6" />
                        <text x="566" y="110" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="#9f1239">
                          Customer Records
                        </text>
                        <text x="566" y="136" textAnchor="middle" fontSize="17" fontWeight="800" fill="#881337">
                          {graphView.reachableRecords.toLocaleString()}
                        </text>
                      </g>
                    </svg>
                  </div>

                  <div className="adm-graph-kpis">
                    <div>
                      <small>Reachable Records</small>
                      <strong>{graphView.reachableRecords.toLocaleString()}</strong>
                    </div>
                    <div>
                      <small>Blast Score</small>
                      <strong>{graphView.blastScore} / 100</strong>
                    </div>
                    <div>
                      <small>Risk Level</small>
                      <span className="adm-risk-pill">{graphView.severity}</span>
                    </div>
                    <div>
                      <small>Potential Exposure</small>
                      <strong>~ {(graphView.reachableRecords / 1000).toFixed(1)}K Customers</strong>
                    </div>
                  </div>
                </section>

                <div className="adm-right-stack">
                  <section className="soc-card adm-sim-card">
                    <div className="adm-card-head compact">
                      <div>
                        <h3>What-If Access Simulator</h3>
                        <p>Simulate edge cuts to reduce exposure</p>
                      </div>
                    </div>

                    <div className="adm-sim-list">
                      {(selectedGraph?.edges || []).slice(0, 4).map((edge) => {
                        const isCut = (cutEdges || []).some((e) => e.from === edge.from && e.to === edge.to);
                        return (
                          <div key={`${edge.from}->${edge.to}`} className="adm-sim-row">
                            <span>
                              {edge.from} → <b>{edge.to}</b> ({edge.records} rec)
                            </span>
                            <div className="adm-sim-actions">
                              {isCut && (
                                <button
                                  type="button"
                                  className="adm-revoke-mini"
                                  onClick={() => onRevokeEdge(edge)}
                                  disabled={loading}
                                >
                                  Revoke
                                </button>
                              )}
                              <button
                                type="button"
                                className={`adm-toggle-switch ${isCut ? 'on' : ''}`}
                                onClick={() => onToggleEdgeCut(edge)}
                                disabled={loading}
                                aria-label={`Toggle cut for ${edge.to}`}
                              >
                                <span />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                      {(!selectedGraph || selectedGraph.edges.length === 0) && (
                        <div className="soc-muted-sm">Select an employee below to simulate access cuts.</div>
                      )}
                    </div>

                    <div className="adm-sim-footer">
                      <div className="adm-sim-banner">
                        <strong>
                          {simulation
                            ? `Exposure Reduced by ${reductionPct}%`
                            : `Current Reach: ${graphView.baselineRecords.toLocaleString()} records`}
                        </strong>
                        <small>
                          {simulation
                            ? `${graphView.baselineRecords.toLocaleString()} → ${simulation.simulatedRecords.toLocaleString()} records`
                            : 'Toggle switches or run Auto-Cut optimization'}
                        </small>
                      </div>
                      <button
                        type="button"
                        className="soc-btn-orange"
                        disabled={loading || !selectedGraph}
                        onClick={simulation ? onClearSimulation : onSimulateOptimal}
                      >
                        {simulation ? '↺ Reset' : '► Simulate'}
                      </button>
                    </div>
                  </section>

                  <section className="soc-card adm-timeline-card">
                    <div className="adm-card-head compact">
                      <div>
                        <h3>Risk Timeline: {graphView.root}</h3>
                        <p>Chronological scan trend and spike detection</p>
                      </div>
                      <div className="adm-tl-pills">
                        <span>
                          Latest: <b>{selectedHistory?.latestRisk ?? graphView.rootRisk}</b>
                        </span>
                        <span className="danger">
                          Delta:{' '}
                          <b>
                            {(selectedHistory?.delta ?? 0) >= 0
                              ? `+${selectedHistory?.delta ?? 0}`
                              : selectedHistory?.delta}
                          </b>
                        </span>
                      </div>
                    </div>

                    <div className="adm-tl-chart-wrap">
                      {hoverPoint && (
                        <span className="adm-tl-tip">
                          {hoverPoint.label}: Risk {hoverPoint.risk}
                        </span>
                      )}
                      <svg viewBox="0 0 300 112" className="adm-tl-svg">
                        <defs>
                          <linearGradient id="admTlFill" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#f97316" stopOpacity="0.3" />
                            <stop offset="100%" stopColor="#f97316" stopOpacity="0.02" />
                          </linearGradient>
                        </defs>
                        {[20, 45, 70, 96].map((y) => (
                          <line key={y} x1="22" y1={y} x2="292" y2={y} stroke="#e2e8f0" strokeWidth="1" />
                        ))}
                        {areaPath && <path d={areaPath} fill="url(#admTlFill)" />}
                        {linePath && <path d={linePath} fill="none" stroke="#f97316" strokeWidth="2.5" strokeLinecap="round" />}
                        {chartCoords.map((pt) => (
                          <g
                            key={`${pt.label}-${pt.idx}`}
                            onMouseEnter={() => setHoverPoint(pt)}
                            onMouseLeave={() => setHoverPoint(null)}
                            className="adm-tl-dot"
                          >
                            <circle cx={pt.x} cy={pt.y} r="5.5" fill="#fff" stroke="#f97316" strokeWidth="2.4" />
                            <text x={pt.x} y="109" textAnchor="middle" fontSize="8.5" fill="#64748b">
                              {pt.label}
                            </text>
                          </g>
                        ))}
                      </svg>
                    </div>
                  </section>
                </div>
              </div>

              {/* LIVE CUSTOMER & OPERATOR RISK INVENTORY + CUSTOM EDGE FORM */}
              <section className="soc-card soc-admin-panel" style={{ marginTop: 16 }}>
                <div className="soc-results-head" style={{ marginBottom: 12 }}>
                  <strong>Customer &amp; Operator Risk Inventory ({filteredRows.length})</strong>
                  {selectedGraph && (
                    <span className="soc-issues-pill">Active Graph: {selectedGraph.root}</span>
                  )}
                </div>

                {filteredRows.length === 0 ? (
                  <p className="empty">No matching scan records found.</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Account ID</th>
                          <th>Risk</th>
                          <th>Findings</th>
                          <th>Last scan</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredRows.map((r) => (
                          <tr key={r._id}>
                            <td><code>{r._id}</code></td>
                            <td>
                              <span className={`badge ${r.risk >= 15 ? 'high' : r.risk > 0 ? 'med' : 'clean'}`}>
                                {r.risk}
                              </span>
                            </td>
                            <td>
                              {r.findings.map((f) => `${f.type}${f.line ? `@L${f.line}` : ''}`).join(', ') || 'Clean'}
                            </td>
                            <td>{new Date(r.scannedAt).toLocaleString()}</td>
                            <td>
                              <div className="actions">
                                <button
                                  type="button"
                                  className="secondary"
                                  disabled={loading}
                                  onClick={() => {
                                    onInspectGraph(r._id);
                                    onInspectHistory(r._id);
                                  }}
                                >
                                  Inspect Graph
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {selectedGraph && (
                  <form className="edge-form" style={{ marginTop: 14 }} onSubmit={onAddEdge}>
                    <span>Add custom downstream edge from <code>{selectedGraph.root}</code>:</span>
                    <input
                      value={edgeTo}
                      onChange={(e) => setEdgeTo(e.target.value)}
                      placeholder="Target node (e.g. drive:hr)"
                      required
                    />
                    <input
                      type="number"
                      min="0"
                      value={edgeRecords}
                      onChange={(e) => setEdgeRecords(e.target.value)}
                      placeholder="Records"
                    />
                    <button type="submit" disabled={loading}>Add Edge</button>
                  </form>
                )}
              </section>
            </>
          )}

          {tab !== 'exposure' && (
            <section className="soc-card soc-admin-panel">
              {tab === 'tasks' && (
                <TasksPanel
                  tasks={tasks}
                  taskStatus={taskStatus}
                  onStatusFilter={onStatusFilter}
                  draftResult={draftResult}
                  loading={loading}
                  onApprove={onApprove}
                  onCoApprove={onCoApprove}
                  onReject={onReject}
                  onDraft={onDraft}
                />
              )}
              {tab === 'compliance' && <CompliancePanel compliance={compliance} />}
              {tab === 'rag' && (
                <PolicyRagPanel
                  query={ragQuery}
                  setQuery={setRagQuery}
                  matches={ragMatches}
                  loading={loading}
                  onSearch={onRagSearch}
                />
              )}
              {tab === 'audit' && (
                <AuditPanel
                  token={auth.token}
                  auditVerify={auditVerify}
                  auditProof={auditProof}
                  auditLogs={auditLogs}
                  auditAlerts={auditAlerts}
                  loading={loading}
                  onRefresh={onRefresh}
                />
              )}
              {tab === 'telemetry' && <TelemetryPanel metrics={metrics} health={health} />}
              {tab === 'security' && (
                <MfaPanel
                  token={auth.token}
                  initialEnabled={auth.mfaEnabled}
                  onEnabled={onMfaEnabled}
                  onPasswordRotated={onLogout}
                />
              )}
              {tab === 'agent' && <AgentPanel token={auth.token} employees={rows} />}
              {tab === 'users' && (
                <div className="adm-users-panel">
                  <div className="soc-results-head" style={{ marginBottom: 14 }}>
                    <div>
                      <strong>Registered Customer &amp; Operator Directory ({filteredUsers.length})</strong>
                      <p className="soc-muted" style={{ margin: '4px 0 0', fontSize: '0.84rem' }}>
                        Live Redis presence, masked AES-256-GCM KYC verification state, and real-time risk score. Zero raw PII exposed.
                      </p>
                    </div>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <span className="adm-online-pill">
                        <i className="live-dot" /> {onlineUsersCount} Online Now
                      </span>
                      <button type="button" className="adm-outline-btn" disabled={loading} onClick={onRefresh}>
                        Sync Directory
                      </button>
                    </div>
                  </div>

                  <div className="adm-users-kpis">
                    <div className="adm-user-kpi">
                      <span>Total Registered</span>
                      <strong>{adminUsers.length}</strong>
                    </div>
                    <div className="adm-user-kpi">
                      <span>DigiLocker e-KYC</span>
                      <strong>{digiVerifiedCount}</strong>
                    </div>
                    <div className="adm-user-kpi">
                      <span>Full KYC Verified</span>
                      <strong className="ok">{fullKycVerifiedCount}</strong>
                    </div>
                    <div className="adm-user-kpi">
                      <span>Flagged Mismatch</span>
                      <strong className={flaggedUsersCount > 0 ? 'danger' : ''}>{flaggedUsersCount}</strong>
                    </div>
                  </div>

                  <div className="adm-chip-row" role="group" aria-label="Filter registered users">
                    {[
                      { id: 'all', label: `All (${adminUsers.length})` },
                      { id: 'online', label: `Online (${onlineUsersCount})` },
                      { id: 'digilocker', label: `DigiLocker (${digiVerifiedCount})` },
                      { id: 'verified', label: `Verified (${fullKycVerifiedCount})` },
                      { id: 'flagged', label: `Flagged (${flaggedUsersCount})` },
                    ].map((chip) => (
                      <button
                        key={chip.id}
                        type="button"
                        className={`adm-chip-btn ${userFilter === chip.id ? 'active' : ''}`}
                        onClick={() => setUserFilter(chip.id)}
                      >
                        {chip.label}
                      </button>
                    ))}
                  </div>

                  {filteredUsers.length === 0 ? (
                    <p className="empty">No registered users match the active filter.</p>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Customer / Full Name</th>
                            <th>Live Status</th>
                            <th>DigiLocker e-KYC</th>
                            <th>Banking &amp; Penny-Drop (Masked)</th>
                            <th>KYC Status</th>
                            <th>Risk</th>
                            <th>Last Activity</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredUsers.map((u) => (
                            <tr key={u.username}>
                              <td>
                                <div><strong>{u.fullName || u.username}</strong></div>
                                <div className="soc-muted" style={{ fontSize: '0.78rem' }}>
                                  <code>@{u.username}</code> &bull; {u.role}
                                  {u.email ? ` • ${u.email}` : ''}
                                </div>
                              </td>
                              <td>
                                <span className={`adm-online-pill ${u.online ? '' : 'offline'}`}>
                                  <i className={u.online ? 'live-dot' : 'offline-dot'} />
                                  {u.online ? 'Online' : 'Offline'}
                                </span>
                                {u.emailVerified && (
                                  <div style={{ marginTop: 4, fontSize: '0.72rem', color: '#047857', fontWeight: 700 }}>
                                    OTP Verified
                                  </div>
                                )}
                              </td>
                              <td style={{ fontSize: '0.78rem' }}>
                                {u.digilockerVerified ? (
                                  <>
                                    <span className="adm-kyc-pill verified">DigiLocker Verified</span>
                                    <div className="soc-muted" style={{ marginTop: 4 }}>
                                      {u.digilockerName} &bull; {(u.digilockerDocs || []).length} e-docs
                                    </div>
                                  </>
                                ) : (
                                  <span className="adm-kyc-pill pending">DigiLocker Pending</span>
                                )}
                              </td>
                              <td style={{ fontSize: '0.8rem' }}>
                                {u.accountVerified || u.bankingVerified ? (
                                  <>
                                    <div>
                                      <b>{u.bankName || 'Bank'}:</b> {u.ifscMasked || '—'} / ••••{u.accountLast4 || '—'}
                                    </div>
                                    <div>
                                      <b>PAN:</b> {u.panMasked || '—'} &bull; <b>Aadhaar:</b> {u.aadhaarMasked || '—'}
                                    </div>
                                    {u.pennyDropRef && (
                                      <div className="soc-muted">
                                        {u.pennyDropRef}
                                        {u.nameMatchScore != null && ` • Match ${u.nameMatchScore}%`}
                                      </div>
                                    )}
                                  </>
                                ) : (
                                  <span className="soc-muted">Not verified yet</span>
                                )}
                              </td>
                              <td>
                                <span
                                  className={`adm-kyc-pill ${
                                    u.kycStatus === 'verified'
                                      ? 'verified'
                                      : u.kycStatus === 'flagged'
                                        ? 'flagged'
                                        : 'pending'
                                  }`}
                                >
                                  {u.kycStatus === 'verified'
                                    ? 'KYC Verified'
                                    : u.kycStatus === 'flagged'
                                      ? 'Name Mismatch'
                                      : u.kycStatus === 'partial'
                                        ? 'Partial KYC'
                                        : 'Pending KYC'}
                                </span>
                              </td>
                              <td>
                                <span className={`badge ${(u.risk || 0) >= 15 ? 'high' : (u.risk || 0) > 0 ? 'med' : 'clean'}`}>
                                  {u.risk ?? 0}
                                </span>
                              </td>
                              <td style={{ fontSize: '0.78rem' }}>
                                <div>{u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : 'Never logged in'}</div>
                                {u.scannedAt && (
                                  <div className="soc-muted">Scan: {new Date(u.scannedAt).toLocaleString()}</div>
                                )}
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="secondary"
                                  disabled={loading}
                                  onClick={() => {
                                    onInspectGraph(u.username);
                                    onInspectHistory(u.username);
                                    setTab('exposure');
                                  }}
                                >
                                  Inspect Graph
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
