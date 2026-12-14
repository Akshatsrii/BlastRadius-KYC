import { useState } from 'react';

export default function App() {
  const [token, setToken] = useState('');
  const [rows, setRows] = useState(null);
  const [tasks, setTasks] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function loadDashboard(authToken) {
    const headers = { Authorization: `Bearer ${authToken}` };
    const [riskRes, taskRes] = await Promise.all([
      fetch('/risk', { headers }),
      fetch('/tasks', { headers }),
    ]);
    if (!riskRes.ok || !taskRes.ok) throw new Error('Sirf admin dekh sakta hai');
    const [riskData, taskData] = await Promise.all([riskRes.json(), taskRes.json()]);
    setRows(riskData);
    setTasks(taskData);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const body = JSON.stringify(Object.fromEntries(new FormData(e.target)));
      const login = await fetch('/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      });
      if (!login.ok) throw new Error('Login fail hua');
      const data = await login.json();
      setToken(data.token);
      await loadDashboard(data.token);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleApprove(taskId) {
    setError('');
    try {
      const res = await fetch(`/tasks/${taskId}/approve`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error('Task approve nahi ho saka');
      setTasks((prev) => prev.filter((t) => t._id !== taskId));
    } catch (err) {
      setError(err.message);
    }
  }

  if (!rows) {
    return (
      <main className="auth-shell">
        <form className="card" onSubmit={handleSubmit}>
          <h1>BlastRadius KYC</h1>
          <p className="subtitle">Security admin login to inspect employee exposure</p>
          <input name="username" placeholder="Username" autoComplete="username" required />
          <input
            name="password"
            type="password"
            placeholder="Password"
            autoComplete="current-password"
            required
          />
          <button type="submit" disabled={loading}>
            {loading ? 'Logging in...' : 'Login'}
          </button>
          {error && <p className="error" role="alert">{error}</p>}
        </form>
      </main>
    );
  }

  return (
    <main className="dashboard">
      <header className="dash-header">
        <div>
          <h1>Employee exposure</h1>
          <p className="subtitle">Latest scan risk per employee (highest risk first)</p>
        </div>
        <div className="actions">
          <button type="button" className="secondary" onClick={() => loadDashboard(token)}>
            Refresh
          </button>
          <button
            type="button"
            className="secondary"
            onClick={() => {
              setToken('');
              setRows(null);
              setTasks([]);
            }}
          >
            Logout
          </button>
        </div>
      </header>

      {error && <p className="error" role="alert">{error}</p>}

      {rows.length === 0 ? (
        <p className="empty">Abhi koi scan nahi hai.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Employee</th>
                <th>Risk</th>
                <th>Findings</th>
                <th>Last scan</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r._id}>
                  <td><code>{r._id}</code></td>
                  <td>
                    <span className={`badge ${r.risk >= 15 ? 'high' : r.risk > 0 ? 'med' : 'clean'}`}>
                      {r.risk}
                    </span>
                  </td>
                  <td>{r.findings.map((f) => f.type).join(', ') || 'Clean'}</td>
                  <td>{new Date(r.scannedAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="tasks-section">
        <h2>Pending fix approvals</h2>
        <p className="subtitle">
          Approval authorizes remediation — re-scan to confirm risk actually drops.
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
                      <button type="button" onClick={() => handleApprove(t._id)}>
                        Approve
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}
