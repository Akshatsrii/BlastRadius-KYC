export default function CompliancePanel({ compliance }) {
  if (!compliance) {
    return <p className="empty">Compliance posture data load nahi hua.</p>;
  }

  const gradeClass =
    compliance.grade === 'A' ? 'ok' : compliance.grade === 'B' ? 'warn' : 'danger';

  return (
    <section>
      <div className="blast-summary">
        <div>
          <h3>Banking Regulatory Compliance Posture</h3>
          <p className="subtitle">
            Automated mapping of active PII/secret exposures and remediation SLAs against RBI, DPDP Act 2023, PCI-DSS v4.0, and CERT-In controls.
          </p>
        </div>
        <div className="blast-kpis">
          <span className="pill">
            Score: <b className={`kpi-inline ${gradeClass}`}>{compliance.score}/100 ({compliance.grade})</b>
          </span>
          <span className="pill">
            Affected Employees: <b>{compliance.affectedEmployees}/{compliance.totalEmployees}</b>
          </span>
          <span className={`pill ${compliance.overdueTasks > 0 ? 'danger' : ''}`}>
            Overdue SLAs: <b>{compliance.overdueTasks}</b>
          </span>
          <span className="pill">
            Verified Fixes: <b>{compliance.verifiedTasks}</b>
          </span>
        </div>
      </div>

      <div className="compliance-grid">
        {(compliance.frameworks || []).map((fw) => (
          <article key={fw.framework} className="policy-card">
            <div className="policy-head">
              <strong>{fw.framework}</strong>
              <span className={`badge ${fw.status === 'compliant' ? 'clean' : 'high'}`}>
                {fw.status === 'compliant' ? 'COMPLIANT' : `${fw.openControls} OPEN`}
              </span>
            </div>
            <p className="muted">
              {fw.findings.length > 0
                ? `Active exposures: ${fw.findings.join(', ')}`
                : 'No active unmasked exposures detected for this framework.'}
            </p>
          </article>
        ))}
      </div>

      {(compliance.violations || []).length > 0 && (
        <div className="table-wrap" style={{ marginTop: 16 }}>
          <table>
            <thead>
              <tr>
                <th>Control ID</th>
                <th>Framework</th>
                <th>Finding Type</th>
                <th>Employees Affected</th>
                <th>Control Requirement</th>
              </tr>
            </thead>
            <tbody>
              {compliance.violations.map((v) => (
                <tr key={v.controlId}>
                  <td><code>{v.controlId}</code></td>
                  <td>{v.framework}</td>
                  <td><span className="pill danger">{v.type}</span></td>
                  <td>{v.count}</td>
                  <td>{v.title}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
