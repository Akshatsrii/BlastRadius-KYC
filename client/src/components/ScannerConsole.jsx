import { useState } from 'react';
import { apiRequest } from '../api';

export default function ScannerConsole({ auth, onLogout }) {
  const [scanEmpId, setScanEmpId] = useState('emp-demo');
  const [scanMails, setScanMails] = useState('PAN ABCDE1234F\npassword: Test@123\nUPI rahul@okaxis');
  const [scanOutput, setScanOutput] = useState(null);
  const [redactOutput, setRedactOutput] = useState(null);
  const [copiedRedact, setCopiedRedact] = useState(false);
  const [asyncJob, setAsyncJob] = useState(null);
  const [ocrOutput, setOcrOutput] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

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

  const handleRedactPreview = () =>
    runAction(async () => {
      const mails = scanMails.split('\n').filter((line) => line.trim().length > 0);
      const { data } = await apiRequest('/scan/redact', auth.token, {
        method: 'POST',
        body: JSON.stringify({ mails }),
      });
      setRedactOutput(data);
      setCopiedRedact(false);
    });

  const handleCopyRedacted = async () => {
    if (!redactOutput?.redactedMails?.length || !navigator.clipboard) return;
    await navigator.clipboard.writeText(redactOutput.redactedMails.join('\n'));
    setCopiedRedact(true);
    setTimeout(() => setCopiedRedact(false), 1500);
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

  return (
    <main className="dashboard">
      <header className="dash-header">
        <div>
          <div className="brand-badge">Zero-PII Scanner Node</div>
          <h1>Scanner Ingestion Console</h1>
          <p className="subtitle">
            Signed in as <code>{auth.username}</code> • Raw PII is discarded immediately after classification
          </p>
        </div>
        <button type="button" className="secondary" onClick={onLogout}>Logout</button>
      </header>

      {error && <p className="error" role="alert">{error}</p>}

      <section className="panel-grid">
        <form className="panel" onSubmit={handleSyncScan}>
          <h2>Mailbox Text Scan &amp; Safe Redactor</h2>
          <label>
            Employee ID
            <input value={scanEmpId} onChange={(e) => setScanEmpId(e.target.value)} required />
          </label>
          <label>
            Synthetic Emails (one per line)
            <textarea
              rows={5}
              value={scanMails}
              onChange={(e) => setScanMails(e.target.value)}
            />
          </label>
          <div className="actions">
            <button type="submit" disabled={loading}>Run Sync Scan</button>
            <button type="button" className="secondary" disabled={loading} onClick={handleAsyncScan}>
              Queue Async Job
            </button>
            <button type="button" className="secondary" disabled={loading} onClick={handleRedactPreview}>
              Safe Redact (Zero-Store)
            </button>
          </div>
          {scanOutput && (
            <div className="result-box">
              <b>Sync Result:</b> Risk <code>{scanOutput.risk}</code> • Findings:{' '}
              {scanOutput.findings
                .map((f) => `${f.type}(${f.weight}${f.line ? ` @L${f.line}` : ''})`)
                .join(', ') || 'Clean'}
            </div>
          )}
          {redactOutput && (
            <div className="draft-box">
              <div className="draft-head">
                <strong>Sanitized Preview ({redactOutput.totalRedacted} redacted)</strong>
                <button type="button" className="secondary" onClick={handleCopyRedacted}>
                  {copiedRedact ? 'Copied' : 'Copy Clean'}
                </button>
              </div>
              <p>{redactOutput.redactedMails.join('\n')}</p>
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
            Preprocesses uploaded image via Sharp + Tesseract OCR and discards raw text immediately.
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
