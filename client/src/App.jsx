import { useState } from 'react';
import { apiRequest } from './api';
import BlastGraph from './BlastGraph';
import ScannerConsole from './components/ScannerConsole';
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
      <main className="auth-shell">
        <form className="card login-card" onSubmit={handleLogin}>
          <div className="brand-row">
            <div className="soc-brand-inline">
              <img src="/assets/logo-b.png" alt="BlastRadius logo" className="soc-logo-sm" />
              <span className="brand-badge">DSPM • Zero-PII Banking</span>
            </div>
            <span className="live-dot-wrap"><i className="live-dot" /> Live</span>
          </div>
          <h1>
            BlastRadius <span className="text-orange">KYC</span>
          </h1>
          <p className="subtitle">Pre-breach exposure, blast graph &amp; policy compliance console</p>

          <label>
            Username
            <input
              name="username"
              value={loginUser}
              onChange={(e) => setLoginUser(e.target.value)}
              placeholder="admin1 or scanner1"
              autoComplete="username"
              required
            />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              value={loginPass}
              onChange={(e) => setLoginPass(e.target.value)}
              placeholder="Enter password"
              autoComplete="current-password"
              required
            />
          </label>
          {mfaChallenge && (
            <label>
              6-digit MFA OTP
              <input
                name="otp"
                value={loginOtp}
                onChange={(e) => setLoginOtp(e.target.value)}
                placeholder="Enter 6-digit OTP"
                inputMode="numeric"
                maxLength={6}
                required
              />
            </label>
          )}
          <button type="submit" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign in to Console'}
          </button>

          <div className="demo-fill">
            <span className="muted" style={{ margin: 0, fontSize: '0.78rem' }}>Quick Demo Fill:</span>
            <div className="actions">
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setLoginUser('admin1');
                  setLoginPass('MyLongPass456');
                  setMfaChallenge(false);
                }}
              >
                Admin (admin1)
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setLoginUser('scanner1');
                  setLoginPass('MyLongPass123');
                  setMfaChallenge(false);
                }}
              >
                Scanner (scanner1)
              </button>
            </div>
          </div>

          {error && <p className="error" role="alert">{error}</p>}
        </form>
      </main>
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

  return (
    <main className="dashboard">
      <header className="dash-header">
        <div>
          <div className="brand-row" style={{ marginBottom: 6 }}>
            <span className="brand-badge">BlastRadius SOC</span>
            <span className="live-dot-wrap">
              <i className="live-dot" /> {health?.database || 'neon-postgres'}
            </span>
          </div>
          <h1>BlastRadius KYC Console</h1>
          <p className="subtitle">
            Admin: <code>{auth.username}</code>
            {cacheStatus && <> • Risk Cache: <code>{cacheStatus}</code></>}
            {health && <> • Policy Chunks: <code>{health.policyChunks}</code></>}
            {metrics && <> • p95: <code>{metrics.latencyMs?.p95 ?? 0}ms</code></>}
          </p>
        </div>
        <div className="actions">
          <button
            type="button"
            className="secondary"
            disabled={loading}
            onClick={() => runAction(() => loadAdminData(auth.token))}
          >
            Refresh
          </button>
          <button type="button" className="secondary" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </header>

      <section className="kpi-grid">
        <div className="kpi kpi-info">
          <span className="kpi-label">Scanned Employees</span>
          <strong className="kpi-value">{rows.length}</strong>
        </div>
        <div className="kpi kpi-danger">
          <span className="kpi-label">High Risk (≥15)</span>
          <strong className="kpi-value danger">{highRiskCount}</strong>
        </div>
        <div className="kpi kpi-warn">
          <span className="kpi-label">Pending Approvals</span>
          <strong className="kpi-value warn">{tasks.length}</strong>
        </div>
        <div className="kpi kpi-ok">
          <span className="kpi-label">Compliance Posture</span>
          <strong className={`kpi-value ${compliance?.grade === 'A' ? 'ok' : compliance?.grade === 'B' ? 'warn' : 'danger'}`}>
            {compliance ? `${compliance.score}% (${compliance.grade})` : '—'}
          </strong>
        </div>
        <div className="kpi kpi-info">
          <span className="kpi-label">HMAC Audit Chain</span>
          <strong className={`kpi-value ${auditVerify?.firstBadIndex === -1 ? 'ok' : 'danger'}`}>
            {auditVerify
              ? auditVerify.firstBadIndex === -1
                ? `INTACT (${auditVerify.entries})`
                : `TAMPERED #${auditVerify.firstBadIndex}`
              : '—'}
          </strong>
        </div>
      </section>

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

      <nav className="tabs" aria-label="Console sections">
        <button
          type="button"
          className={tab === 'exposure' ? 'tab active' : 'tab'}
          onClick={() => setTab('exposure')}
        >
          Exposure & Blast Graph
        </button>
        <button
          type="button"
          className={tab === 'tasks' ? 'tab active' : 'tab'}
          onClick={() => setTab('tasks')}
        >
          Approvals ({tasks.length})
        </button>
        <button
          type="button"
          className={tab === 'rag' ? 'tab active' : 'tab'}
          onClick={() => setTab('rag')}
        >
          Policy RAG
        </button>
        <button
          type="button"
          className={tab === 'compliance' ? 'tab active' : 'tab'}
          onClick={() => setTab('compliance')}
        >
          Compliance Posture
        </button>
        <button
          type="button"
          className={tab === 'audit' ? 'tab active' : 'tab'}
          onClick={() => setTab('audit')}
        >
          Audit Log
        </button>
        <button
          type="button"
          className={tab === 'telemetry' ? 'tab active' : 'tab'}
          onClick={() => setTab('telemetry')}
        >
          SRE Telemetry
        </button>
        <button
          type="button"
          className={tab === 'agent' ? 'tab active' : 'tab'}
          onClick={() => setTab('agent')}
        >
          AI Triage Agent
        </button>
      </nav>

      {error && <p className="error" role="alert">{error}</p>}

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
    </main>
  );
}
