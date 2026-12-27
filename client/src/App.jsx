import { useState } from 'react';
import { apiRequest } from './api';
import BlastGraph from './BlastGraph';
import ScannerConsole from './components/ScannerConsole';
import SocShell from './components/SocShell';
import TasksPanel from './components/TasksPanel';
import PolicyRagPanel from './components/PolicyRagPanel';
import AuditPanel from './components/AuditPanel';
import TelemetryPanel from './components/TelemetryPanel';
import AgentPanel from './components/AgentPanel';
import MfaPanel from './components/MfaPanel';
import CompliancePanel from './components/CompliancePanel';

export default function App() {
  const [auth, setAuth] = useState(null); // { token, role, username }
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loginOtp, setLoginOtp] = useState('');
  const [mfaChallenge, setMfaChallenge] = useState(false);
  const [tab, setTab] = useState('exposure');
  const [rows, setRows] = useState([]);
  const [tasks, setTasks] = useState([]);
  const [taskStatus, setTaskStatus] = useState('pending');
  const [compliance, setCompliance] = useState(null);
  const [auditVerify, setAuditVerify] = useState(null);
  const [auditProof, setAuditProof] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [auditAlerts, setAuditAlerts] = useState(null);
  const [health, setHealth] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [cacheStatus, setCacheStatus] = useState('');
  const [selectedGraph, setSelectedGraph] = useState(null);
  const [simulation, setSimulation] = useState(null);
  const [cutEdges, setCutEdges] = useState([]);
  const [selectedHistory, setSelectedHistory] = useState(null);
  const [search, setSearch] = useState('');

  const [draftResult, setDraftResult] = useState(null);
  const [ragQuery, setRagQuery] = useState('');
  const [ragMatches, setRagMatches] = useState([]);

  const [edgeTo, setEdgeTo] = useState('drive:branch-loans-2026');
  const [edgeRecords, setEdgeRecords] = useState('1500');

  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function loadAdminData(token, statusFilter = taskStatus) {
    const [riskRes, taskRes, compRes, verifyRes, proofRes, logsRes, alertsRes, healthRes, metricsRes] =
      await Promise.all([
        apiRequest('/risk', token),
        apiRequest(`/tasks?status=${encodeURIComponent(statusFilter)}`, token),
        apiRequest('/compliance/posture', token),
        apiRequest('/audit/verify', token),
        apiRequest('/audit/proof', token),
        apiRequest('/audit/logs?limit=20', token),
        apiRequest('/audit/alerts', token),
        apiRequest('/health'),
        apiRequest('/metrics', token),
      ]);
    setRows(riskRes.data);
    setCacheStatus(riskRes.cacheHeader || '');
    setTasks(taskRes.data);
    setCompliance(compRes.data);
    setAuditVerify(verifyRes.data);
    setAuditProof(proofRes.data);
    setAuditLogs(logsRes.data);
    setAuditAlerts(alertsRes.data);
    setHealth(healthRes.data);
    setMetrics(metricsRes.data);
  }

  async function runAction(fn) {
    setError('');
    setLoading(true);
    try {
      await fn();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function handleLogin(e) {
    e.preventDefault();
    const payload = { username: loginUser.trim(), password: loginPass };
    if (mfaChallenge && loginOtp.trim()) payload.otp = loginOtp.trim();
    runAction(async () => {
      try {
        const { data } = await apiRequest('/login', '', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (data.role === 'admin') {
          await loadAdminData(data.token);
          setTab('exposure');
        }
        setMfaChallenge(false);
        setLoginOtp('');
        setAuth(data);
      } catch (err) {
        if (err.data?.mfaRequired) setMfaChallenge(true);
        throw err;
      }
    });
  }

  async function handleLogout() {
    if (auth?.token) {
      try {
        await apiRequest('/logout', auth.token, { method: 'POST' });
      } catch {
        // clear local session even if token already expired
      }
    }
    setAuth(null);
    setRows([]);
    setTasks([]);
    setCompliance(null);
    setAuditVerify(null);
    setAuditProof(null);
    setAuditLogs([]);
    setAuditAlerts(null);
    setMetrics(null);
    setSelectedGraph(null);
    setSimulation(null);
    setCutEdges([]);
    setSelectedHistory(null);
    setDraftResult(null);
    setRagMatches([]);
    setError('');
  }

  const handleInspectGraph = (employeeId) =>
    runAction(async () => {
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(employeeId)}`, auth.token);
      setSelectedGraph(data);
      setSimulation(null);
      setCutEdges([]);
    });

  const runSimulation = async (employeeId, nextCuts) => {
    if (nextCuts.length === 0) {
      setSimulation(null);
      return;
    }
    const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(employeeId)}/simulate`, auth.token, {
      method: 'POST',
      body: JSON.stringify({ cutEdges: nextCuts }),
    });
    setSimulation(data);
  };

  const handleToggleEdgeCut = (edge) =>
    runAction(async () => {
      if (!selectedGraph) return;
      const key = `${edge.from}->${edge.to}`;
      const exists = cutEdges.some((e) => `${e.from}->${e.to}` === key);
      const nextCuts = exists
        ? cutEdges.filter((e) => `${e.from}->${e.to}` !== key)
        : [...cutEdges, { from: edge.from, to: edge.to }];
      setCutEdges(nextCuts);
      await runSimulation(selectedGraph.root, nextCuts);
    });

  const handleSimulateOptimal = () =>
    runAction(async () => {
      if (!selectedGraph) return;
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(selectedGraph.root)}/simulate`, auth.token, {
        method: 'POST',
        body: JSON.stringify({ cutEdges: [] }),
      });
      const best = data.rankedRecommendations?.[0];
      if (!best) return;
      const nextCuts = [{ from: best.from, to: best.to }];
      setCutEdges(nextCuts);
      await runSimulation(selectedGraph.root, nextCuts);
    });

  const handleClearSimulation = () => {
    setCutEdges([]);
    setSimulation(null);
  };

  const handleRevokeEdge = (edge) =>
    runAction(async () => {
      if (!selectedGraph) return;
      await apiRequest('/graph/edges', auth.token, {
        method: 'DELETE',
        body: JSON.stringify({ from: edge.from, to: edge.to }),
      });
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(selectedGraph.root)}`, auth.token);
      setSelectedGraph(data);
      setCutEdges([]);
      setSimulation(null);
    });

  const handleInspectHistory = (employeeId) =>
    runAction(async () => {
      const { data } = await apiRequest(`/risk/${encodeURIComponent(employeeId)}/history`, auth.token);
      setSelectedHistory(data);
    });

  const handleAddEdge = (e) => {
    e.preventDefault();
    if (!selectedGraph) return;
    runAction(async () => {
      await apiRequest('/graph/edges', auth.token, {
        method: 'POST',
        body: JSON.stringify({
          from: selectedGraph.root,
          to: edgeTo,
          toType: 'shared_drive',
          relation: 'reads_drive',
          sensitivity: 8,
          recordsExposed: Number(edgeRecords) || 0,
        }),
      });
      const { data } = await apiRequest(
        `/blast-radius/${encodeURIComponent(selectedGraph.root)}`,
        auth.token
      );
      setSelectedGraph(data);
    });
  };

  const handleApprove = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/approve`, auth.token, { method: 'POST' });
      await loadAdminData(auth.token);
    });

  const handleCoApprove = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/co-approve`, auth.token, { method: 'POST' });
      await loadAdminData(auth.token);
    });

  const handleReject = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/reject`, auth.token, {
        method: 'POST',
        body: JSON.stringify({ reason: 'False positive / risk accepted by Security Admin' }),
      });
      await loadAdminData(auth.token);
    });

  const handleStatusFilter = (nextStatus) =>
    runAction(async () => {
      setTaskStatus(nextStatus);
      const { data } = await apiRequest(`/tasks?status=${encodeURIComponent(nextStatus)}`, auth.token);
      setTasks(data);
    });

  const handleDraft = (taskId) =>
    runAction(async () => {
      try {
        const { data } = await apiRequest(`/tasks/${taskId}/draft`, auth.token, { method: 'POST' });
        setDraftResult(data);
      } catch (err) {
        const task = tasks.find((t) => t._id === taskId);
        if (task) {
          const { data: ragData } = await apiRequest('/rag/query', auth.token, {
            method: 'POST',
            body: JSON.stringify({ query: `${task.type} ${task.action}`, topK: 2 }),
          });
          setDraftResult({
            draft: `LLM unavailable (${err.message}). Deterministic action: ${task.action}`,
            citations: ragData.matches,
          });
          return;
        }
        throw err;
      }
    });

  const handleRagSearch = (queryText) =>
    runAction(async () => {
      const q = (queryText ?? ragQuery).trim();
      if (!q) return;
      setRagQuery(q);
      const { data } = await apiRequest('/rag/query', auth.token, {
        method: 'POST',
        body: JSON.stringify({ query: q, topK: 3 }),
      });
      setRagMatches(data.matches);
    });

  if (!auth) {
    return (
      <div className="login-page">
        <img
          src="/assets/login-hero-bg.jpg"
          alt=""
          aria-hidden="true"
          className="login-hero-bg"
        />

        <header className="login-topbar">
          <div className="login-brand-lockup">
            <img src="/assets/logo-b.png" alt="BlastRadius logo" className="login-top-logo" />
            <span className="login-brand-sep" aria-hidden="true" />
            <div>
              <div className="login-top-title">
                BlastRadius <span className="text-orange">KYC</span>
              </div>
              <div className="login-top-sub">Pre-Breach DSPM for Indian Banking</div>
            </div>
          </div>
          <span className="login-live-pill">
            <i className="live-dot" /> Live
          </span>
        </header>

        <main className="login-stage">
          <section className="login-hero-copy" aria-label="Platform highlights">
            <h1 className="login-hero-title">
              Secure Today.
              <br />
              Stay <span className="text-orange">Compliant</span> Tomorrow.
            </h1>
            <p className="login-hero-sub">
              Detect KYC data exposure, map blast radius,
              <br />
              and stay ahead of cyber threats — before they happen.
            </p>

            <div className="login-feature-grid">
              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none">
                    <path d="M12 2.5 4.5 5.6v5.7c0 4.9 3.2 9.4 7.5 10.7 4.3-1.3 7.5-5.8 7.5-10.7V5.6L12 2.5Z" fill="#f97316" />
                    <path d="m9.1 12.1 2 2 3.9-4.1" stroke="#fff" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
                <span>Zero-PII<br />Scanning</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#1e293b" strokeWidth="1.7">
                    <path d="M6 6l6 6m6-6l-6 6m0 0l-6 6m6-6l6 6" />
                    <circle cx="6" cy="6" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="18" cy="6" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="12" cy="12" r="2.4" fill="#fff" stroke="#f97316" strokeWidth="2" />
                    <circle cx="6" cy="18" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="18" cy="18" r="2.6" fill="#f97316" stroke="#ea580c" />
                  </svg>
                </div>
                <span>Blast Radius<br />Graph</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none">
                    <rect x="6" y="6" width="12" height="12" rx="2.5" fill="#f97316" />
                    <path d="M9 3v3m3-3v3m3-3v3M9 18v3m3-3v3m3-3v3M3 9h3m-3 3h3m-3 3h3M18 9h3m-3 3h3m-3 3h3" stroke="#ea580c" strokeWidth="1.8" strokeLinecap="round" />
                    <text x="12" y="14.6" textAnchor="middle" fill="#fff" fontSize="7.4" fontWeight="800" fontFamily="system-ui, sans-serif">AI</text>
                  </svg>
                </div>
                <span>AI Triage<br />Agent</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none">
                    <path d="M6.5 3.5h8.2l3.8 3.8V19a1.5 1.5 0 0 1-1.5 1.5h-10.5A1.5 1.5 0 0 1 5 19V5a1.5 1.5 0 0 1 1.5-1.5Z" fill="#1e293b" />
                    <path d="M9 9.5h6M9 12.5h4" stroke="#fff" strokeWidth="1.5" strokeLinecap="round" />
                    <circle cx="16.8" cy="16.8" r="4.2" fill="#f97316" stroke="#fff" strokeWidth="1.2" />
                    <path d="m15 16.8 1.2 1.2 2.4-2.4" stroke="#fff" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
                <span>Compliance<br />Ready</span>
              </div>
            </div>
          </section>

          <form className="login-card-panel" onSubmit={handleLogin}>
            <div className="login-card-head">
              <img src="/assets/logo-b.png" alt="BlastRadius logo" className="login-card-logo" />
              <h1 className="login-card-title">
                BlastRadius <span className="text-orange">KYC</span>
              </h1>
              <p className="login-card-sub">
                Pre-breach exposure, blast graph &amp; policy compliance console
              </p>
              <div className="login-shield-divider" aria-hidden="true">
                <span className="login-divider-line" />
                <span className="login-shield-chip">
                  <svg viewBox="0 0 20 20" width="14" height="14" fill="none">
                    <path d="M10 1.8 3.5 4.4v4.7c0 4 2.7 7.7 6.5 8.9 3.8-1.2 6.5-4.9 6.5-8.9V4.4L10 1.8Z" fill="#f97316" />
                    <path d="m7.6 10 1.6 1.6 3.3-3.4" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <span className="login-divider-line" />
              </div>
            </div>

            <div className="login-field">
              <label htmlFor="login-username" className="login-field-label">
                <svg viewBox="0 0 20 20" width="15" height="15" fill="#1e293b" aria-hidden="true">
                  <path d="M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 7a6 6 0 1 1 12 0H4Z" />
                </svg>
                Username
              </label>
              <div className="login-input-wrap">
                <svg viewBox="0 0 20 20" width="16" height="16" fill="#64748b" className="login-input-icon" aria-hidden="true">
                  <path d="M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 7a6 6 0 1 1 12 0H4Z" />
                </svg>
                <input
                  id="login-username"
                  name="username"
                  value={loginUser}
                  onChange={(e) => setLoginUser(e.target.value)}
                  placeholder="Enter username"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            <div className="login-field">
              <label htmlFor="login-password" className="login-field-label">
                <svg viewBox="0 0 20 20" width="15" height="15" fill="#1e293b" aria-hidden="true">
                  <path d="M6 8V6a4 4 0 1 1 8 0v2h1a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 15 18H5a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 5 8h1Zm2 0h4V6a2 2 0 1 0-4 0v2Z" />
                </svg>
                Password
              </label>
              <div className="login-input-wrap">
                <svg viewBox="0 0 20 20" width="16" height="16" fill="#64748b" className="login-input-icon" aria-hidden="true">
                  <path d="M6 8V6a4 4 0 1 1 8 0v2h1a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 15 18H5a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 5 8h1Zm2 0h4V6a2 2 0 1 0-4 0v2Z" />
                </svg>
                <input
                  id="login-password"
                  name="password"
                  type={showPass ? 'text' : 'password'}
                  value={loginPass}
                  onChange={(e) => setLoginPass(e.target.value)}
                  placeholder="Enter password"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  className="login-eye-btn"
                  onClick={() => setShowPass((v) => !v)}
                  aria-label={showPass ? 'Hide password' : 'Show password'}
                  title={showPass ? 'Hide password' : 'Show password'}
                >
                  {showPass ? (
                    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12Z" />
                      <circle cx="12" cy="12" r="2.8" />
                    </svg>
                  ) : (
                    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M3 3l18 18" />
                      <path d="M10.6 5.2A10.7 10.7 0 0 1 12 5c6.5 0 10 7 10 7a16.8 16.8 0 0 1-3.2 4.3M6.7 6.7C4.1 8.5 2 12 2 12s3.5 7 10 7c1.8 0 3.4-.4 4.8-1.1" />
                      <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
                    </svg>
                  )}
                </button>
              </div>
            </div>

            {mfaChallenge && (
              <div className="login-field">
                <label htmlFor="login-otp" className="login-field-label">
                  6-digit MFA OTP
                </label>
                <div className="login-input-wrap">
                  <input
                    id="login-otp"
                    name="otp"
                    value={loginOtp}
                    onChange={(e) => setLoginOtp(e.target.value)}
                    placeholder="Enter 6-digit OTP"
                    inputMode="numeric"
                    maxLength={6}
                    style={{ paddingLeft: 14 }}
                    required
                  />
                </div>
              </div>
            )}

            <button type="submit" className="login-submit-btn" disabled={loading}>
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" />
                <polyline points="10 17 15 12 10 7" />
                <line x1="15" y1="12" x2="3" y2="12" />
              </svg>
              {loading ? 'Signing in...' : 'Sign in to Console'}
            </button>

            <div className="login-demo-section">
              <span className="login-demo-label">Quick Demo Fill:</span>
              <div className="login-demo-row">
                <button
                  type="button"
                  className="login-demo-btn"
                  onClick={() => {
                    setLoginUser('admin1');
                    setLoginPass('MyLongPass456');
                    setMfaChallenge(false);
                  }}
                >
                  <svg viewBox="0 0 20 20" width="15" height="15" fill="none" aria-hidden="true">
                    <path d="M10 2 4 4.5v4.6c0 3.9 2.5 7.4 6 8.5 3.5-1.1 6-4.6 6-8.5V4.5L10 2Z" fill="#0f172a" />
                    <path d="m7.7 9.8 1.6 1.6 3.1-3.2" stroke="#fff" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  Admin (admin1)
                </button>
                <button
                  type="button"
                  className="login-demo-btn"
                  onClick={() => {
                    setLoginUser('scanner1');
                    setLoginPass('MyLongPass123');
                    setMfaChallenge(false);
                  }}
                >
                  <svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="#0f172a" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
                    <path d="M3.5 7V4.5A1 1 0 0 1 4.5 3.5H7M13 3.5h2.5a1 1 0 0 1 1 1V7M16.5 13v2.5a1 1 0 0 1-1 1H13M7 16.5H4.5a1 1 0 0 1-1-1V13M6.5 10h7" />
                  </svg>
                  Scanner (scanner1)
                </button>
              </div>
            </div>

            {error && <p className="error" role="alert">{error}</p>}

            <div className="login-card-footer">
              <span className="login-divider-line" />
              <span>DETECT &bull; ANALYZE &bull; MITIGATE</span>
              <span className="login-divider-line" />
            </div>
          </form>
        </main>

        <footer className="login-bottom-badge">
          <svg viewBox="0 0 22 22" width="19" height="19" fill="none" aria-hidden="true">
            <path d="M11 2 4 4.8v5.1c0 4.3 2.9 8.2 7 9.5 4.1-1.3 7-5.2 7-9.5V4.8L11 2Z" fill="#fff" />
            <path d="m8.2 10.9 2 2 3.8-4" stroke="#f97316" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>
            Banking-Grade Security <span className="login-footer-sep">|</span> Powered by Advanced DSPM &amp; RAG
          </span>
        </footer>
      </div>
    );
  }

  if (auth.role === 'scanner') {
    return <ScannerConsole auth={auth} onLogout={handleLogout} />;
  }

  const filteredRows = rows.filter((r) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      r._id.toLowerCase().includes(q) ||
      r.findings.some((f) => f.type.toLowerCase().includes(q))
    );
  });

  const highRiskCount = rows.filter((r) => r.risk >= 15).length;
  const medRiskCount = rows.filter((r) => r.risk > 0 && r.risk < 15).length;
  const cleanCount = rows.filter((r) => r.risk === 0).length;
  const totalScanned = rows.length || 1;

  const adminNavItems = [
    {
      id: 'exposure',
      label: 'Exposure & Blast',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <circle cx="10" cy="10" r="3" />
          <path d="M10 2.5v3m0 9v3M2.5 10h3m9 0h3" strokeLinecap="round" />
        </svg>
      ),
      onClick: () => setTab('exposure'),
    },
    {
      id: 'tasks',
      label: `Approvals (${tasks.length})`,
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M10 2 4 5v5c0 4 2.5 6.8 6 8 3.5-1.2 6-4 6-8V5l-6-3Z" />
          <path d="m7.5 10 1.8 1.8 3.4-3.6" />
        </svg>
      ),
      onClick: () => setTab('tasks'),
    },
    {
      id: 'rag',
      label: 'Policy RAG',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M4 4.5h9l3 3V16H4V4.5Z" />
          <path d="M7 9h6M7 12h4" />
        </svg>
      ),
      onClick: () => setTab('rag'),
    },
    {
      id: 'compliance',
      label: 'Compliance',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <circle cx="10" cy="10" r="7" />
          <path d="m7.5 10 2 2 3.5-3.8" />
        </svg>
      ),
      onClick: () => setTab('compliance'),
    },
    {
      id: 'audit',
      label: 'Audit Log',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="4" y="3.5" width="12" height="13" rx="1.5" />
          <path d="M7 7.5h6M7 10.5h6M7 13.5h4" />
        </svg>
      ),
      onClick: () => setTab('audit'),
    },
    {
      id: 'telemetry',
      label: 'SRE Telemetry',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M2.5 11h3l2-5 3 8 2.5-5 1.5 2h3" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
      onClick: () => setTab('telemetry'),
    },
    {
      id: 'agent',
      label: 'AI Triage Agent',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="5" y="5" width="10" height="10" rx="2" />
          <path d="M8 2.5v2.5M12 2.5v2.5M8 15v2.5M12 15v2.5" />
        </svg>
      ),
      onClick: () => setTab('agent'),
    },
    {
      id: 'refresh',
      label: loading ? 'Syncing...' : 'Sync Snapshot',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M16.5 10a6.5 6.5 0 1 1-1.9-4.6M16.5 3.5v3h-3" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
      onClick: () => runAction(() => loadAdminData(auth.token)),
    },
  ];

  return (
    <SocShell
      auth={auth}
      navItems={adminNavItems}
      activeNav={tab}
      onLogout={handleLogout}
      liveLabel={health?.database ? 'Live' : 'Live'}
    >
      <div className="soc-title-kpi-row">
        <div className="soc-page-title">
          <div className="soc-title-icon">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#f97316" strokeWidth="2">
              <path d="M12 3 4.5 6v5.5c0 4.8 3.2 9.1 7.5 10.5 4.3-1.4 7.5-5.7 7.5-10.5V6L12 3Z" />
              <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <h1>BlastRadius SOC Console</h1>
            <p>
              Cache: <b>{cacheStatus || 'MISS'}</b> • Policy Chunks: <b>{health?.policyChunks ?? 0}</b> • p95:{' '}
              <b>{metrics?.latencyMs?.p95 ?? 0}ms</b>
            </p>
          </div>
        </div>

        <div className="soc-top-kpis">
          <div className="soc-spark-card">
            <div className="spark-head">
              <span className="spark-ico spark-ico-orange">
                <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M4 6V4h2M14 4h2v2M16 14v2h-2M6 16H4v-2M6 10h8" />
                </svg>
              </span>
            </div>
            <div className="spark-body">
              <div>
                <div className="spark-val">{rows.length}</div>
                <div className="spark-lbl">Scanned Profiles</div>
                <div className="spark-delta ok">
                  {auditVerify?.firstBadIndex === -1 ? `Audit Intact (${auditVerify.entries})` : 'Check Chain'}
                </div>
              </div>
              <svg viewBox="0 0 80 34" className="spark-svg">
                <path d="M2 30 Q18 28 28 22 T52 16 T78 6 L78 34 L2 34 Z" fill="#fed7aa66" />
                <path d="M2 30 Q18 28 28 22 T52 16 T78 6" fill="none" stroke="#f97316" strokeWidth="2" />
              </svg>
            </div>
          </div>

          <div className="soc-spark-card">
            <div className="spark-head">
              <span className="spark-ico spark-ico-red">▲</span>
            </div>
            <div className="spark-body">
              <div>
                <div className="spark-val">{highRiskCount}</div>
                <div className="spark-lbl">High Risk (≥15)</div>
                <div className="spark-delta danger">Pending: {tasks.length}</div>
              </div>
              <svg viewBox="0 0 80 34" className="spark-svg">
                <path d="M2 30 Q22 28 35 20 T58 24 T78 8 L78 34 L2 34 Z" fill="#fecaca77" />
                <path d="M2 30 Q22 28 35 20 T58 24 T78 8" fill="none" stroke="#ef4444" strokeWidth="2" />
              </svg>
            </div>
          </div>

          <div className="soc-spark-card">
            <div className="spark-head">
              <span className="spark-ico spark-ico-blue">
                <svg viewBox="0 0 20 20" width="15" height="15" fill="currentColor">
                  <path d="M10 2 4 4.5v5c0 4 2.5 6.8 6 8.5 3.5-1.7 6-4.5 6-8.5v-5L10 2Z" />
                </svg>
              </span>
            </div>
            <div className="spark-body">
              <div>
                <div className="spark-val">{compliance ? `${compliance.score}%` : '—'}</div>
                <div className="spark-lbl">
                  Compliance {compliance ? `(${compliance.grade})` : 'Score'}
                </div>
              </div>
              <svg viewBox="0 0 80 34" className="spark-svg">
                <path d="M2 30 Q20 28 36 24 T60 18 T78 6 L78 34 L2 34 Z" fill="#bfdbfe77" />
                <path d="M2 30 Q20 28 36 24 T60 18 T78 6" fill="none" stroke="#2563eb" strokeWidth="2" />
              </svg>
            </div>
          </div>
        </div>
      </div>

      {rows.length > 0 && (
        <section className="posture-bar-wrap" aria-label="Risk distribution">
          <div className="posture-bar-head">
            <span>Fleet Exposure Breakdown</span>
            <span className="muted" style={{ margin: 0, fontSize: '0.82rem' }}>
              {highRiskCount} Critical • {medRiskCount} Moderate • {cleanCount} Clean
            </span>
          </div>
          <div className="posture-bar">
            {highRiskCount > 0 && (
              <div className="seg seg-high" style={{ width: `${(highRiskCount / totalScanned) * 100}%` }} />
            )}
            {medRiskCount > 0 && (
              <div className="seg seg-med" style={{ width: `${(medRiskCount / totalScanned) * 100}%` }} />
            )}
            {cleanCount > 0 && (
              <div className="seg seg-clean" style={{ width: `${(cleanCount / totalScanned) * 100}%` }} />
            )}
          </div>
        </section>
      )}

      {error && <p className="soc-alert-err" role="alert">{error}</p>}

      <div className="soc-card soc-admin-panel">

      {tab === 'exposure' && (
        <section>
          <div className="toolbar">
            <input
              type="search"
              placeholder="Filter by employeeId or finding (e.g. PAN, PASSWORD, API_SECRET)..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          {filteredRows.length === 0 ? (
            <p className="empty">Koi matching scan record nahi mila.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Employee</th>
                    <th>Risk</th>
                    <th>Findings</th>
                    <th>Last scan</th>
                    <th>Blast Radius</th>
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
                        {r.findings
                          .map((f) => `${f.type}${f.line ? `@L${f.line}` : ''}`)
                          .join(', ') || 'Clean'}
                      </td>
                      <td>{new Date(r.scannedAt).toLocaleString()}</td>
                      <td>
                        <div className="actions">
                          <button
                            type="button"
                            className="secondary"
                            disabled={loading}
                            onClick={() => handleInspectGraph(r._id)}
                          >
                            Inspect Path
                          </button>
                          <button
                            type="button"
                            className="secondary"
                            disabled={loading}
                            onClick={() => handleInspectHistory(r._id)}
                          >
                            History
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selectedHistory && (
            <div className="blast-card">
              <div className="blast-summary">
                <div>
                  <h3>Risk Timeline: <code>{selectedHistory.employeeId}</code></h3>
                  <p className="subtitle">Chronological scan trend and spike detection</p>
                </div>
                <div className="blast-kpis">
                  <span className="pill">Latest: <b>{selectedHistory.latestRisk}</b></span>
                  <span className={`pill ${selectedHistory.delta > 0 ? 'danger' : ''}`}>
                    Delta: <b>{selectedHistory.delta >= 0 ? `+${selectedHistory.delta}` : selectedHistory.delta}</b>
                  </span>
                  {selectedHistory.spike && <span className="pill danger"><b>SPIKE ALERT</b></span>}
                </div>
              </div>
              <ul className="paths-list">
                {selectedHistory.history.map((h, i) => (
                  <li key={`${h.createdAt}-${i}`}>
                    <span>
                      Risk <b>{h.risk}</b> — {(h.findings || []).map((f) => f.type).join(', ') || 'Clean'}
                    </span>
                    <span className="muted">{new Date(h.createdAt).toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {selectedGraph && (
            <>
              <BlastGraph
                graph={selectedGraph}
                simulation={simulation}
                cutEdges={cutEdges}
                loading={loading}
                onToggleEdgeCut={handleToggleEdgeCut}
                onSimulateOptimal={handleSimulateOptimal}
                onClearSimulation={handleClearSimulation}
                onRevokeEdge={handleRevokeEdge}
              />
              <form className="edge-form" onSubmit={handleAddEdge}>
                <span>Add custom downstream access edge from <code>{selectedGraph.root}</code>:</span>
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
            </>
          )}
        </section>
      )}

      {tab === 'tasks' && (
        <TasksPanel
          tasks={tasks}
          taskStatus={taskStatus}
          onStatusFilter={handleStatusFilter}
          draftResult={draftResult}
          loading={loading}
          onApprove={handleApprove}
          onCoApprove={handleCoApprove}
          onReject={handleReject}
          onDraft={handleDraft}
        />
      )}

      {tab === 'compliance' && <CompliancePanel compliance={compliance} />}

      {tab === 'rag' && (
        <PolicyRagPanel
          query={ragQuery}
          setQuery={setRagQuery}
          matches={ragMatches}
          loading={loading}
          onSearch={handleRagSearch}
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
          onRefresh={() => runAction(() => loadAdminData(auth.token))}
        />
      )}

      {tab === 'telemetry' && (
        <>
          <TelemetryPanel metrics={metrics} health={health} />
          <MfaPanel
            token={auth.token}
            initialEnabled={auth.mfaEnabled}
            onEnabled={() => setAuth((prev) => ({ ...prev, mfaEnabled: true }))}
            onPasswordRotated={handleLogout}
          />
        </>
      )}

      {tab === 'agent' && <AgentPanel token={auth.token} employees={rows} />}
      </div>
    </SocShell>
  );
}
