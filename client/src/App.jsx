import { useState } from 'react';
import { apiRequest } from './api';
import BlastGraph from './BlastGraph';

const PRESET_QUERIES = [
  'Aadhaar masked vault email prohibition',
  'Exposed password rotation before deletion',
  'Rescan verified vs reopened pending',
  'OCR scanned KYC hygiene',
];

export default function App() {
  const [auth, setAuth] = useState(null); // { token, role, username }
  const [tab, setTab] = useState('exposure');
  const [rows, setRows] = useState([]);
  const [tasks, setTasks] = useState([]);
  const [auditVerify, setAuditVerify] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [health, setHealth] = useState(null);
  const [cacheStatus, setCacheStatus] = useState('');
  const [selectedGraph, setSelectedGraph] = useState(null);
  const [search, setSearch] = useState('');

  const [draftResult, setDraftResult] = useState(null);
  const [ragQuery, setRagQuery] = useState('');
  const [ragMatches, setRagMatches] = useState([]);

  // Scanner console state
  const [scanEmpId, setScanEmpId] = useState('emp-demo');
  const [scanMails, setScanMails] = useState('PAN ABCDE1234F\npassword: Test@123');
  const [scanOutput, setScanOutput] = useState(null);
  const [asyncJob, setAsyncJob] = useState(null);
  const [ocrOutput, setOcrOutput] = useState(null);

  // Edge builder state
  const [edgeTo, setEdgeTo] = useState('drive:branch-loans-2026');
  const [edgeRecords, setEdgeRecords] = useState('1500');

  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function loadAdminData(token) {
    const [riskRes, taskRes, verifyRes, logsRes, healthRes] = await Promise.all([
      apiRequest('/risk', token),
      apiRequest('/tasks', token),
      apiRequest('/audit/verify', token),
      apiRequest('/audit/logs?limit=20', token),
      apiRequest('/health'),
    ]);
    setRows(riskRes.data);
    setCacheStatus(riskRes.cacheHeader || '');
    setTasks(taskRes.data);
    setAuditVerify(verifyRes.data);
    setAuditLogs(logsRes.data);
    setHealth(healthRes.data);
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
    const body = JSON.stringify(Object.fromEntries(new FormData(e.target)));
    runAction(async () => {
      const { data } = await apiRequest('/login', '', { method: 'POST', body });
      if (data.role === 'admin') {
        await loadAdminData(data.token);
        setTab('exposure');
      }
      setAuth(data);
    });
  }

  function handleLogout() {
    setAuth(null);
    setRows([]);
    setTasks([]);
    setAuditVerify(null);
    setAuditLogs([]);
    setSelectedGraph(null);
    setDraftResult(null);
    setRagMatches([]);
    setScanOutput(null);
    setAsyncJob(null);
    setOcrOutput(null);
    setError('');
  }

  const handleInspectGraph = (employeeId) =>
    runAction(async () => {
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(employeeId)}`, auth.token);
      setSelectedGraph(data);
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

  const handleDraft = (taskId) =>
    runAction(async () => {
      try {
        const { data } = await apiRequest(`/tasks/${taskId}/draft`, auth.token, { method: 'POST' });
        setDraftResult(data);
      } catch (err) {
        // Still surface grounded Policy RAG citations if Anthropic key is unconfigured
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

  const handleSyncScan = (e) => {
    e.preventDefault();
    runAction(async () => {
      const mails = scanMails.split('\n').filter((line) => line.trim().length > 0);
      const { data } = await apiRequest('/scan', auth.token, {
        method: 'POST',
        body: JSON.stringify({ employeeId: scanEmpId, mails }),
      });
      setScanOutput(data);
    });
  };

  const handleAsyncScan = () =>
    runAction(async () => {
      const mails = scanMails.split('\n').filter((line) => line.trim().length > 0);
      const { data } = await apiRequest('/scan/async', auth.token, {
        method: 'POST',
        body: JSON.stringify({ employeeId: scanEmpId, mails }),
      });
      setAsyncJob(data);
      setTimeout(async () => {
        try {
          const { data: polled } = await apiRequest(`/jobs/${data.jobId}`, auth.token);
          setAsyncJob(polled);
        } catch {
          // ignore transient poll error
        }
      }, 250);
    });

  const handleImageUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    runAction(async () => {
      const base64 = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(new Error('File read failed'));
        reader.readAsDataURL(file);
      });
      const { data } = await apiRequest('/scan/image', auth.token, {
        method: 'POST',
        body: JSON.stringify({ employeeId: scanEmpId, imageBase64: base64 }),
      });
      setOcrOutput(data);
    });
  };

  if (!auth) {
    return (
      <main className="auth-shell">
        <form className="card" onSubmit={handleLogin}>
          <h1>BlastRadius KYC</h1>
          <p className="subtitle">Pre-breach exposure, blast graph & policy compliance console</p>
          <input name="username" placeholder="Username (admin1 / scanner1)" autoComplete="username" required />
          <input
            name="password"
            type="password"
            placeholder="Password"
            autoComplete="current-password"
            required
          />
          <button type="submit" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign in'}
          </button>
          {error && <p className="error" role="alert">{error}</p>}
        </form>
      </main>
    );
  }

  if (auth.role === 'scanner') {
    return (
      <main className="dashboard">
        <header className="dash-header">
          <div>
            <h1>Scanner Ingestion Console</h1>
            <p className="subtitle">
              Signed in as <code>{auth.username}</code> (scanner role — raw PII is never returned or stored)
            </p>
          </div>
          <button type="button" className="secondary" onClick={handleLogout}>Logout</button>
        </header>

        {error && <p className="error" role="alert">{error}</p>}

        <section className="panel-grid">
          <form className="panel" onSubmit={handleSyncScan}>
            <h2>Mailbox Text Scan</h2>
            <label>
              Employee ID
              <input value={scanEmpId} onChange={(e) => setScanEmpId(e.target.value)} required />
            </label>
            <label>
              Synthetic Emails (one per line)
              <textarea
                rows={4}
                value={scanMails}
                onChange={(e) => setScanMails(e.target.value)}
              />
            </label>
            <div className="actions">
              <button type="submit" disabled={loading}>Run Sync Scan</button>
              <button type="button" className="secondary" disabled={loading} onClick={handleAsyncScan}>
                Queue Async Job
              </button>
            </div>
            {scanOutput && (
              <div className="result-box">
                <b>Sync Result:</b> Risk <code>{scanOutput.risk}</code> • Findings:{' '}
                {scanOutput.findings.map((f) => `${f.type}(${f.weight})`).join(', ') || 'Clean'}
              </div>
            )}
            {asyncJob && (
              <div className="result-box">
                <b>Job {asyncJob.id || asyncJob.jobId}:</b> <code>{asyncJob.status}</code>
                {asyncJob.result && ` • Risk ${asyncJob.result.risk}`}
              </div>
            )}
          </form>

          <div className="panel">
            <h2>OCR Scanned KYC Image</h2>
            <p className="subtitle">
              Preprocesses image via Sharp + Tesseract OCR and discards raw text immediately.
            </p>
            <input type="file" accept="image/*" onChange={handleImageUpload} disabled={loading} />
            {ocrOutput && (
              <div className="result-box">
                <b>Confidence:</b> {ocrOutput.confidence}% • <b>Risk:</b> {ocrOutput.risk} •{' '}
                <b>Findings:</b> {ocrOutput.findings.map((f) => f.type).join(', ') || 'Clean'}
              </div>
            )}
          </div>
        </section>
      </main>
    );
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

  return (
    <main className="dashboard">
      <header className="dash-header">
        <div>
          <h1>BlastRadius KYC Console</h1>
          <p className="subtitle">
            Admin: <code>{auth.username}</code>
            {cacheStatus && <> • Risk Cache: <code>{cacheStatus}</code></>}
            {health && <> • Policy Chunks: <code>{health.policyChunks}</code></>}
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
        <div className="kpi">
          <span className="kpi-label">Scanned Employees</span>
          <strong className="kpi-value">{rows.length}</strong>
        </div>
        <div className="kpi">
          <span className="kpi-label">High Risk (≥15)</span>
          <strong className="kpi-value danger">{highRiskCount}</strong>
        </div>
        <div className="kpi">
          <span className="kpi-label">Pending Approvals</span>
          <strong className="kpi-value warn">{tasks.length}</strong>
        </div>
        <div className="kpi">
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
          className={tab === 'audit' ? 'tab active' : 'tab'}
          onClick={() => setTab('audit')}
        >
          Audit Log
        </button>
      </nav>

      {error && <p className="error" role="alert">{error}</p>}

      {tab === 'exposure' && (
        <section>
          <div className="toolbar">
            <input
              type="search"
              placeholder="Filter by employeeId or finding (e.g. PAN, PASSWORD)..."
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
                      <td>{r.findings.map((f) => f.type).join(', ') || 'Clean'}</td>
                      <td>{new Date(r.scannedAt).toLocaleString()}</td>
                      <td>
                        <button
                          type="button"
                          className="secondary"
                          disabled={loading}
                          onClick={() => handleInspectGraph(r._id)}
                        >
                          Inspect Path
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selectedGraph && (
            <>
              <BlastGraph graph={selectedGraph} />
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
        <section>
          <p className="subtitle">
            Approval authorizes remediation — re-scan moves tasks to <code>verified</code> (or reopens as <code>pending</code> if PII persists).
          </p>
          {tasks.length === 0 ? (
            <p className="empty">Koi pending fix task nahi hai.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Employee</th>
                    <th>Type</th>
                    <th>Suggested fix</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {tasks.map((t) => (
                    <tr key={t._id}>
                      <td><code>{t.employeeId}</code></td>
                      <td>{t.type}</td>
                      <td>{t.action}</td>
                      <td>
                        <div className="actions">
                          <button type="button" disabled={loading} onClick={() => handleApprove(t._id)}>
                            Approve
                          </button>
                          <button
                            type="button"
                            className="secondary"
                            disabled={loading}
                            onClick={() => handleDraft(t._id)}
                          >
                            Draft + RAG
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {draftResult && (
            <div className="draft-box">
              <strong>Reminder Draft (admin review before sending):</strong>
              <p>{draftResult.draft}</p>
              {(draftResult.citations || []).length > 0 && (
                <div className="citations">
                  <b>Grounded Policy Citations:</b>
                  {draftResult.citations.map((c) => (
                    <div key={c.id} className="cite-item">
                      <code>[{c.id}]</code> {c.title} (score {c.score})
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {tab === 'rag' && (
        <section>
          <form
            className="rag-form"
            onSubmit={(e) => {
              e.preventDefault();
              handleRagSearch();
            }}
          >
            <input
              value={ragQuery}
              onChange={(e) => setRagQuery(e.target.value)}
              placeholder="Ask banking KYC retention policy (e.g. Aadhaar vault, password rotation)..."
            />
            <button type="submit" disabled={loading}>Search Policy</button>
          </form>

          <div className="presets">
            {PRESET_QUERIES.map((q) => (
              <button
                key={q}
                type="button"
                className="secondary"
                onClick={() => handleRagSearch(q)}
              >
                {q}
              </button>
            ))}
          </div>

          <div className="rag-results">
            {ragMatches.map((m) => (
              <article key={m.id} className="policy-card">
                <div className="policy-head">
                  <strong><code>[{m.id}]</code> {m.title}</strong>
                  <span className="muted">
                    Hybrid {m.score} (BM25 {m.bm25} • Cosine {m.cosine})
                  </span>
                </div>
                <p>{m.content}</p>
              </article>
            ))}
          </div>
        </section>
      )}

      {tab === 'audit' && (
        <section>
          <div className="toolbar">
            <button
              type="button"
              onClick={() => runAction(() => loadAdminData(auth.token))}
              disabled={loading}
            >
              Re-Verify HMAC Chain
            </button>
            {auditVerify && (
              <span className="muted">
                Checked <b>{auditVerify.entries}</b> chained entries • <code>firstBadIndex: {auditVerify.firstBadIndex}</code>
              </span>
            )}
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>User</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>HMAC Hash</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((l) => (
                  <tr key={l.seq}>
                    <td>#{l.seq}</td>
                    <td><code>{l.username}</code></td>
                    <td><code>{l.action}</code></td>
                    <td>{l.status}</td>
                    <td><code>{String(l.hash || '').slice(0, 14)}…</code></td>
                    <td>{new Date(l.at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </main>
  );
}
