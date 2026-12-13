import { useState } from 'react';

export default function App() {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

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
      const { token } = await login.json();

      const res = await fetch('/risk', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error('Sirf admin dekh sakta hai');
      setRows(await res.json());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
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
        <button type="button" className="secondary" onClick={() => setRows(null)}>
          Logout
        </button>
      </header>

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
    </main>
  );
}
