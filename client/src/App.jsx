import { useState } from 'react';

export default function App() {
  const [token, setToken] = useState('');
  const [rows, setRows] = useState([]);
  const [tasks, setTasks] = useState([]);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function api(path, auth, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(auth && { Authorization: `Bearer ${auth}` }),
      },
    });
    if (!res.ok) throw new Error(`Request fail hui (${res.status})`);
    return res.json();
  }

  async function load(auth) {
    const [riskData, taskData] = await Promise.all([
      api('/risk', auth),
      api('/tasks', auth),
    ]);
    setRows(riskData);
    setTasks(taskData);
  }

  async function run(fn) {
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

  function handleSubmit(e) {
    e.preventDefault();
    const body = JSON.stringify(Object.fromEntries(new FormData(e.target)));
    run(async () => {
      const data = await api('/login', '', { method: 'POST', body });
      await load(data.token);
      setToken(data.token);
    });
  }

  const handleApprove = (taskId) =>
    run(async () => {
      await api(`/tasks/${taskId}/approve`, token, { method: 'POST' });
      await load(token);
    });

  const handleDraft = (taskId) =>
    run(async () => {
      const res = await api(`/tasks/${taskId}/draft`, token, { method: 'POST' });
      setDraft(res.draft);
    });

  if (!token) {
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
          <button
            type="button"
            className="secondary"
            disabled={loading}
            onClick={() => run(() => load(token))}
          >
            Refresh
          </button>
          <button
            type="button"
            className="secondary"
            onClick={() => {
              setToken('');
              setRows([]);
              setTasks([]);
              setDraft('');
              setError('');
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
          <p className="empty">Koi pending task nahi.</p>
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
                          Draft
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {draft && (
          <div className="draft-box">
            <strong>Reminder draft (review before sending — never sent automatically):</strong>
            <p>{draft}</p>
          </div>
        )}
      </section>
    </main>
  );
}
