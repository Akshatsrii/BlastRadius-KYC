import { useState } from 'react';

const STATUS_FILTERS = ['pending', 'approved', 'verified', 'rejected', 'all'];

function formatSla(slaDueAt) {
  if (!slaDueAt) return '24h SLA';
  const diffMs = new Date(slaDueAt).getTime() - Date.now();
  if (diffMs <= 0) return 'OVERDUE';
  const hours = Math.ceil(diffMs / 3600_000);
  return `${hours}h left`;
}

export default function TasksPanel({
  tasks,
  taskStatus = 'pending',
  onStatusFilter,
  draftResult,
  loading,
  onApprove,
  onCoApprove,
  onReject,
  onDraft,
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    if (!draftResult?.draft || !navigator.clipboard) return;
    await navigator.clipboard.writeText(draftResult.draft);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <section>
      <p className="subtitle">
        Approval authorizes remediation — critical findings enforce 4-eyes co-approval &amp; re-scan verification moves tasks to <code>verified</code>.
      </p>

      {onStatusFilter && (
        <div className="presets" aria-label="Task status filter">
          {STATUS_FILTERS.map((st) => (
            <button
              key={st}
              type="button"
              className={taskStatus === st ? 'tab active' : 'secondary'}
              disabled={loading}
              onClick={() => onStatusFilter(st)}
            >
              {st.toUpperCase()}
            </button>
          ))}
        </div>
      )}

      {tasks.length === 0 ? (
        <p className="empty">No tasks match the selected status filter.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Employee</th>
                <th>Type &amp; Severity</th>
                <th>SLA / Status</th>
                <th>Suggested fix</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((t) => {
                const sla = formatSla(t.slaDueAt);
                return (
                  <tr key={t._id}>
                    <td><code>{t.employeeId}</code></td>
                    <td>
                      <div className="actions">
                        <span className="pill">{t.type}</span>
                        {t.severity && (
                          <span className={`badge ${t.severity === 'critical' ? 'high' : t.severity === 'high' ? 'med' : 'clean'}`}>
                            {t.severity}
                          </span>
                        )}
                        {t.dualControlRequired && <span className="pill warn">4-Eyes</span>}
                      </div>
                    </td>
                    <td>
                      <div><code>{t.status}</code></div>
                      <div className={sla === 'OVERDUE' ? 'kpi-value danger' : 'muted'} style={{ fontSize: '0.8rem', margin: 0 }}>
                        {sla}
                      </div>
                    </td>
                    <td>
                      {t.action}
                      {t.approvedBy && (
                        <div className="muted" style={{ fontSize: '0.8rem', margin: 0 }}>
                          Approved by: <code>{t.approvedBy}</code>
                          {t.secondApprovedBy && <> • Co-approved: <code>{t.secondApprovedBy}</code></>}
                        </div>
                      )}
                      {t.rejectionReason && (
                        <div className="muted" style={{ fontSize: '0.8rem', margin: 0 }}>
                          Reason: {t.rejectionReason}
                        </div>
                      )}
                    </td>
                    <td>
                      <div className="actions">
                        {t.status === 'pending' && (
                          <button type="button" disabled={loading} onClick={() => onApprove(t._id)}>
                            Approve
                          </button>
                        )}
                        {t.status === 'approved' && onCoApprove && !t.secondApprovedBy && (
                          <button type="button" disabled={loading} onClick={() => onCoApprove(t._id)}>
                            4-Eyes Co-Approve
                          </button>
                        )}
                        {(t.status === 'pending' || t.status === 'approved') && onReject && (
                          <button type="button" className="secondary" disabled={loading} onClick={() => onReject(t._id)}>
                            Reject
                          </button>
                        )}
                        <button
                          type="button"
                          className="secondary"
                          disabled={loading}
                          onClick={() => onDraft(t._id)}
                        >
                          Draft + RAG
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {draftResult && (
        <div className="draft-box">
          <div className="draft-head">
            <strong>Reminder Draft (admin review before sending):</strong>
            <button type="button" className="secondary" onClick={handleCopy}>
              {copied ? 'Copied' : 'Copy Draft'}
            </button>
          </div>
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
  );
}
