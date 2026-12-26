import { useState } from 'react';
import { apiRequest } from '../api';

export default function AgentPanel({ token, employees }) {
  const [employeeId, setEmployeeId] = useState(employees[0]?._id || 'demo-emp');
  const [goal, setGoal] = useState('Assess blast radius and recommend fastest exposure cut');
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleRun(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const { data } = await apiRequest('/agent/triage', token, {
        method: 'POST',
        body: JSON.stringify({ employeeId, goal }),
      });
      setReport(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <section>
      <p className="subtitle">
        Autonomous ReAct triage agent inspects scan exposure, BFS blast radius, pending tasks, and Policy RAG citations (zero raw PII).
      </p>

      <form className="agent-form" onSubmit={handleRun}>
        <input
          list="employee-options"
          value={employeeId}
          onChange={(e) => setEmployeeId(e.target.value)}
          placeholder="Employee ID (e.g. demo-emp)"
          required
        />
        <datalist id="employee-options">
          {employees.map((emp) => (
            <option key={emp._id} value={emp._id} />
          ))}
        </datalist>
        <input
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          placeholder="Triage goal..."
        />
        <button type="submit" disabled={loading}>
          {loading ? 'Running Agent...' : 'Run AI Triage'}
        </button>
      </form>

      {error && <p className="error" role="alert">{error}</p>}

      {report && (
        <div className="agent-report">
          <div className="policy-head">
            <strong>Triage Brief for <code>{report.employeeId}</code></strong>
            <span className="pill">{report.mode}</span>
          </div>
          <p>{report.summary}</p>

          {report.recommendedEdgeCut && (
            <div className="result-box">
              <b>Priority Access Cut:</b>{' '}
              <code>{report.recommendedEdgeCut.from}</code> → <code>{report.recommendedEdgeCut.to}</code>{' '}
              ({report.recommendedEdgeCut.recordsExposed.toLocaleString()} records • hop {report.recommendedEdgeCut.hop})
            </div>
          )}

          {((report.mitreTechniques || []).length > 0 || (report.complianceControls || []).length > 0) && (
            <div className="blast-kpis">
              {(report.mitreTechniques || []).map((t) => (
                <span key={t.id} className="pill warn">
                  MITRE <code>{t.id}</code>: {t.name}
                </span>
              ))}
              {(report.complianceControls || []).map((c) => (
                <span key={c.controlId} className="pill danger">
                  <code>{c.controlId}</code> ({c.framework})
                </span>
              ))}
            </div>
          )}

          <div className="agent-steps">
            <b>Tool Execution Trace ({report.steps.length} steps)</b>
            <ul className="paths-list">
              {report.steps.map((s) => (
                <li key={`${s.step}-${s.tool}`}>
                  <span><b>Step {s.step}</b>: <code>{s.tool}</code></span>
                  <span className="muted">{s.summary}</span>
                </li>
              ))}
            </ul>
          </div>

          {(report.citations || []).length > 0 && (
            <div className="citations">
              <b>Grounded Policy Citations:</b>
              {report.citations.map((c) => (
                <div key={c.id} className="cite-item">
                  <code>[{c.id}]</code> {c.title} (score {c.score})
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
