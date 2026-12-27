export default function CompliancePanel({ compliance }) {
  if (!compliance) {
    return <p className="empty">Compliance posture metrics are not available yet.</p>;
  }

  const gradeColor =
    compliance.grade === 'A' ? '#16a34a' : compliance.grade === 'B' ? '#d97706' : '#dc2626';
  const radius = 36;
  const circ = 2 * Math.PI * radius;
  const dashOffset = circ - (Math.max(0, Math.min(100, compliance.score)) / 100) * circ;

  return (
    <section>
      <div className="blast-card" style={{ marginTop: 0, marginBottom: 16 }}>
        <div className="compliance-hero">
          <div className="gauge-wrap" aria-label={`Compliance score ${compliance.score}%`}>
            <svg width="92" height="92" viewBox="0 0 92 92">
              <circle cx="46" cy="46" r={radius} fill="none" stroke="#94a3b833" strokeWidth="8" />
              <circle
                cx="46"
                cy="46"
                r={radius}
                fill="none"
                stroke={gradeColor}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circ}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 46 46)"
              />
              <text x="46" y="44" textAnchor="middle" fill="currentColor" fontSize="16" fontWeight="700">
                {compliance.score}%
              </text>
              <text x="46" y="59" textAnchor="middle" fill={gradeColor} fontSize="11" fontWeight="700">
                GRADE {compliance.grade}
              </text>
            </svg>
          </div>

          <div style={{ flex: 1 }}>
            <h3>Banking Regulatory Compliance Posture</h3>
            <p className="subtitle" style={{ marginBottom: 8 }}>
              Automated mapping of active PII/secret exposures and remediation SLAs against RBI, DPDP Act 2023, PCI-DSS v4.0, and CERT-In controls.
            </p>
            <div className="blast-kpis">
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
            <p className="muted" style={{ marginBottom: 0 }}>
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
