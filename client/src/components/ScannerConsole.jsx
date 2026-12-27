import { useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api';
import InteractiveSparkline from './InteractiveSparkline';
import SocShell from './SocShell';

const FINDING_META = {
  AADHAAR: { label: 'Aadhaar Number', masked: 'XXXX-XXXX-•••• (OCR)', level: 'High', icon: 'id' },
  AADHAAR_UNVERIFIED: { label: 'Aadhaar Card No.', masked: 'XXXX-XXXX-•••• (KYC)', level: 'High', icon: 'id' },
  AADHAAR_MASKED: { label: 'Masked Aadhaar', masked: 'XXXX-XXXX-1234', level: 'Medium', icon: 'id' },
  AADHAAR_VID: { label: 'Aadhaar Virtual ID', masked: 'XXXX-XXXX-XXXX-••••', level: 'Medium', icon: 'id' },
  DOB: { label: 'Date of Birth', masked: 'DD/MM/YYYY (KYC)', level: 'Low', icon: 'card' },
  PASSWORD: { label: 'Exposed Password', masked: '•••••••• (Credential)', level: 'High', icon: 'key' },
  API_SECRET: { label: 'API Secret / Token', masked: 'sk-••••-redacted', level: 'High', icon: 'key' },
  CARD: { label: 'Payment Card', masked: 'xxxx-xxxx-xxxx-0366', level: 'High', icon: 'card' },
  PASSPORT: { label: 'Passport Number', masked: 'A••••567 (KYC)', level: 'High', icon: 'id' },
  PAN: { label: 'PAN Number', masked: 'ABCDE••••F', level: 'Medium', icon: 'card' },
  BANK_ACCOUNT: { label: 'Bank Account No.', masked: 'xxxxxx7364', level: 'Medium', icon: 'card' },
  UPI_ID: { label: 'UPI Handle', masked: '••••@upi', level: 'Low', icon: 'phone' },
  PHONE: { label: 'Phone Number', masked: '+91-xxxxxx3210', level: 'Low', icon: 'phone' },
  IFSC: { label: 'IFSC Code', masked: 'SBIN0••••34', level: 'Low', icon: 'card' },
};

const BASE_BARS = [
  { x: 2, y: 22, h: 20, label: 'Mail' },
  { x: 14, y: 14, h: 28, label: 'CRM' },
  { x: 26, y: 24, h: 18, label: 'Tickets' },
  { x: 38, y: 20, h: 22, label: 'Drive' },
  { x: 50, y: 10, h: 32, label: 'Vault' },
  { x: 62, y: 2, h: 40, label: 'Total', accent: true },
];

async function compressImageForOcr(file) {
  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('File read failed'));
    reader.readAsDataURL(file);
  });
  const supportedDirect = /^data:image\/(png|jpeg|jpg|webp);base64,/i.test(dataUrl);
  if (supportedDirect && file.size <= 350 * 1024) return dataUrl;
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => {
      const maxW = 1600;
      const scale = img.width > maxW ? maxW / img.width : 1;
      const canvas = document.createElement('canvas');
      canvas.width = Math.round(img.width * scale);
      canvas.height = Math.round(img.height * scale);
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        resolve(dataUrl);
        return;
      }
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      resolve(canvas.toDataURL('image/jpeg', 0.9));
    };
    img.onerror = () => resolve(dataUrl);
    img.src = dataUrl;
  });
}

function FindingIcon({ kind }) {
  if (kind === 'id') {
    return (
      <span className="f-ico f-ico-red" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor">
          <path d="M10 10a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm-6 7a6 6 0 1 1 12 0H4Z" />
        </svg>
      </span>
    );
  }
  if (kind === 'key') {
    return (
      <span className="f-ico f-ico-red" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor">
          <path d="M12.5 2a5.5 5.5 0 0 0-5.17 7.36L2 14.68V18h3.32l1.2-1.2V15h1.8v-1.8h1.8l1.24-1.24A5.5 5.5 0 1 0 12.5 2Z" />
        </svg>
      </span>
    );
  }
  if (kind === 'phone') {
    return (
      <span className="f-ico f-ico-blue" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor">
          <path d="M4.5 2h3l1.5 4-1.8 1.5a11 11 0 0 0 5.3 5.3L14 11l4 1.5v3A2.5 2.5 0 0 1 15.5 18C8.6 18 2 11.4 2 4.5A2.5 2.5 0 0 1 4.5 2Z" />
        </svg>
      </span>
    );
  }
  return (
    <span className="f-ico f-ico-amber" aria-hidden="true">
      <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor">
        <path d="M2 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v2H2V5Zm0 4h16v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V9Z" />
      </svg>
    </span>
  );
}

export default function ScannerConsole({ auth, onLogout }) {
  const [navSection, setNavSection] = useState('console');
  const [leftTab, setLeftTab] = useState('mailbox'); // mailbox | redact | async
  const [scanEmpId, setScanEmpId] = useState('emp-demo');
  const [scanMails, setScanMails] = useState('');

  const [scanOutput, setScanOutput] = useState(null);
  const [redactOutput, setRedactOutput] = useState(null);
  const [copiedRedact, setCopiedRedact] = useState(false);
  const [asyncJob, setAsyncJob] = useState(null);

  const [ocrPreview, setOcrPreview] = useState('/assets/aadhaar-sample.png');
  const [ocrOutput, setOcrOutput] = useState(null);
  const [hasUploadedOcr, setHasUploadedOcr] = useState(false);
  const [ocrError, setOcrError] = useState('');
  const [ocrScanning, setOcrScanning] = useState(false);
  const [ocrDurationSec, setOcrDurationSec] = useState('1.2');
  const [showOcrDetails, setShowOcrDetails] = useState(false);
  const [showAllActivity, setShowAllActivity] = useState(false);
  const [backendDb, setBackendDb] = useState('Live');
  const [hoveredBar, setHoveredBar] = useState(null);

  const [scansToday, setScansToday] = useState(12480);
  const [recentEvents, setRecentEvents] = useState([
    { text: 'Scan completed — 3 PII found (High: 1)', time: '2 min ago', status: 'Success' },
  ]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const imageInputRef = useRef(null);
  const textFileInputRef = useRef(null);

  useEffect(() => {
    let active = true;
    apiRequest('/health')
      .then(({ data }) => {
        if (active && data?.database) {
          setBackendDb(data.database === 'neon-postgres' ? 'Live • Neon DB' : 'Live');
        }
      })
      .catch(() => {
        // leave default Live label if offline
      });
    return () => {
      active = false;
    };
  }, []);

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

  function getMailLines() {
    const raw = scanMails.trim()
      ? scanMails
      : 'Aadhaar 2987-6543-2101\nPAN ABCDE1234F\nPhone +91-9876543210';
    return raw.split('\n').filter((line) => line.trim().length > 0);
  }

  const handleSyncScan = (e) => {
    if (e) e.preventDefault();
    runAction(async () => {
      const mails = getMailLines();
      const { data } = await apiRequest('/scan', auth.token, {
        method: 'POST',
        body: JSON.stringify({ employeeId: scanEmpId, mails }),
      });
      setScanOutput(data);
      setScansToday((c) => c + 1);
      const highCnt = data.findings.filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
      setRecentEvents((prev) => [
        {
          text: `Scan completed — ${data.findings.length} PII found (High: ${highCnt})`,
          time: 'Just now',
          status: 'Success',
        },
        ...prev.slice(0, 3),
      ]);
    });
  };

  const handleRedactPreview = () =>
    runAction(async () => {
      const mails = getMailLines();
      const { data } = await apiRequest('/scan/redact', auth.token, {
        method: 'POST',
        body: JSON.stringify({ mails }),
      });
      setRedactOutput(data);
      setLeftTab('redact');
      setCopiedRedact(false);
    });

  const handleAsyncScan = () =>
    runAction(async () => {
      const mails = getMailLines();
      const { data } = await apiRequest('/scan/async', auth.token, {
        method: 'POST',
        body: JSON.stringify({ employeeId: scanEmpId, mails }),
      });
      setAsyncJob(data);
      setLeftTab('async');
      setTimeout(async () => {
        try {
          const { data: polled } = await apiRequest(`/jobs/${data.jobId}`, auth.token);
          setAsyncJob(polled);
        } catch {
          // ignore transient poll error
        }
      }, 300);
    });

  const handleClear = () => {
    setScanMails('');
    setScanOutput(null);
    setRedactOutput(null);
    setAsyncJob(null);
    setError('');
  };

  const handleCopyRedacted = async () => {
    if (!redactOutput?.redactedMails?.length || !navigator.clipboard) return;
    await navigator.clipboard.writeText(redactOutput.redactedMails.join('\n'));
    setCopiedRedact(true);
    setTimeout(() => setCopiedRedact(false), 1500);
  };

  const handleTextFileAttach = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setScanMails(String(reader.result || '').slice(0, 20000));
    reader.readAsText(file);
  };

  const handleImageUpload = (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    runAction(async () => {
      setOcrScanning(true);
      setHasUploadedOcr(true);
      setOcrOutput(null);
      setOcrError('');
      const t0 = performance.now();
      try {
        const base64 = await compressImageForOcr(file);
        setOcrPreview(base64);
        const { data } = await apiRequest('/scan/image', auth.token, {
          method: 'POST',
          body: JSON.stringify({ employeeId: scanEmpId, imageBase64: base64 }),
        });
        const elapsed = ((performance.now() - t0) / 1000).toFixed(1);
        setOcrDurationSec(elapsed);
        setOcrOutput(data);
        setScansToday((c) => c + 1);
        const highCnt = data.findings.filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
        setRecentEvents((prev) => [
          {
            text: `OCR scan (${scanEmpId}) — ${data.findings.length} PII found (Conf: ${data.confidence}%, Risk: +${data.risk}, High: ${highCnt})`,
            time: 'Just now',
            status: data.findings.length > 0 ? 'Persisted' : 'Clean',
          },
          ...prev.slice(0, 4),
        ]);
      } catch (err) {
        setOcrError(err.message || 'OCR request failed');
        setRecentEvents((prev) => [
          { text: `OCR upload failed: ${err.message}`, time: 'Just now', status: 'Error' },
          ...prev.slice(0, 4),
        ]);
        throw err;
      } finally {
        setOcrScanning(false);
      }
    });
  };

  const handleDownloadOcrReport = () => {
    const payload = {
      employeeId: scanEmpId,
      generatedAt: new Date().toISOString(),
      ocrConfidence: ocrOutput?.confidence ?? 94,
      riskScore: ocrOutput?.risk ?? 22,
      findings: (ocrOutput?.findings || [
        { type: 'AADHAAR', weight: 10, severity: 'critical' },
        { type: 'PAN', weight: 7, severity: 'high' },
      ]).map((f) => ({ type: f.type, weight: f.weight, severity: f.severity })),
      note: 'Zero-PII audit summary (raw document text discarded)',
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `blastradius-ocr-${scanEmpId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const displayedMailboxFindings = scanOutput
    ? scanOutput.findings.map((f) => {
        const meta = FINDING_META[f.type] || { label: f.type, masked: `Line ${f.line || 1}`, level: 'Medium', icon: 'card' };
        return {
          type: f.type,
          label: meta.label,
          value: f.line ? `${meta.masked} (L${f.line})` : meta.masked,
          level: meta.level,
          icon: meta.icon,
        };
      })
    : [
        { type: 'AADHAAR', label: 'Aadhaar Number', value: 'xxxx-xxxx-1234', level: 'High', icon: 'id' },
        { type: 'PAN', label: 'PAN Number', value: 'ABCDE••••F', level: 'Medium', icon: 'card' },
        { type: 'PHONE', label: 'Phone Number', value: '+91-9876543210', level: 'Low', icon: 'phone' },
      ];

  const filteredFindings = displayedMailboxFindings;

  const displayedOcrFindings = hasUploadedOcr
    ? (ocrOutput?.findings || []).map((f) => {
        const meta = FINDING_META[f.type] || { label: f.type, masked: 'Masked in Vault', level: 'Medium', icon: 'card' };
        return { label: meta.label, value: `${meta.masked} (+${f.weight} risk)`, level: meta.level, icon: meta.icon };
      })
    : [
        { label: 'Aadhaar Number', value: 'XXXX-XXXX-1234', level: 'High', icon: 'id' },
        { label: 'PAN Number', value: 'ABCDE••••F', level: 'Medium', icon: 'card' },
        { label: 'Date of Birth', value: '01/01/1990', level: 'Low', icon: 'card' },
      ];

  const hasLiveData = Boolean(scanOutput || ocrOutput);
  const liveHighCount =
    (scanOutput?.findings || []).filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length +
    (ocrOutput?.findings || []).filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
  const highRiskTotal = hasLiveData ? liveHighCount : 3;

  const activeRisk = hasLiveData ? (scanOutput?.risk || 0) + (ocrOutput?.risk || 0) : 12;
  const complianceScore = hasLiveData ? Math.max(42, Number((100 - activeRisk * 1.15).toFixed(1))) : 98.7;
  const complianceGrade =
    complianceScore >= 90 ? 'A' : complianceScore >= 75 ? 'B' : complianceScore >= 60 ? 'C' : 'D';
  const ringDashOffset = Math.round(163 - (163 * complianceScore) / 100);
  const postureToneColor = complianceScore >= 90 ? '#16a34a' : complianceScore >= 75 ? '#d97706' : '#dc2626';
  const blastStatusLabel = activeRisk >= 20 ? 'High' : activeRisk >= 13 ? 'Moderate' : 'Low';
  const exposedRecordsK = ((1200 + activeRisk * 45) / 1000).toFixed(1);
  const blastBars = BASE_BARS.map((b, i) => {
    const scaleFactor = hasLiveData ? Math.min(1.25, 0.75 + activeRisk / 35) : 1;
    const h = Math.min(42, Math.max(6, Math.round(b.h * scaleFactor)));
    const recCount = Math.round((120 + i * 95) * (1 + activeRisk / 20));
    return {
      ...b,
      h,
      y: 44 - h,
      val: b.accent ? `${exposedRecordsK}K rec` : `${recCount} rec`,
    };
  });

  const scannerNavItems = [
    {
      id: 'console',
      label: 'Scanner Console',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="2.5" y="4.5" width="15" height="11" rx="2" />
          <path d="m3.5 6 6.5 4.5L16.5 6" />
        </svg>
      ),
      onClick: () => {
        setNavSection('console');
        setLeftTab('mailbox');
      },
    },
    {
      id: 'ocr',
      label: 'OCR Image Scan',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="3" y="4.5" width="14" height="11" rx="2" />
          <path d="m4 7 6 4 6-4" />
        </svg>
      ),
      onClick: () => {
        setNavSection('ocr');
        imageInputRef.current?.click();
      },
    },
    {
      id: 'redact',
      label: 'Safe Redact',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M10 2 4 5v5c0 4 2.5 6.8 6 8 3.5-1.2 6-4 6-8V5l-6-3Z" />
          <path d="m7.5 10 1.8 1.8 3.4-3.6" />
        </svg>
      ),
      onClick: () => {
        setNavSection('redact');
        setLeftTab('redact');
      },
    },
    {
      id: 'async',
      label: 'Async Queue',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="3" y="4" width="14" height="4" rx="1" />
          <rect x="3" y="10" width="14" height="6" rx="1" />
        </svg>
      ),
      onClick: () => {
        setNavSection('async');
        setLeftTab('async');
      },
    },
    {
      id: 'reports',
      label: 'Reports',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M4 16V9m4 7V5m4 11v-4m4 4V7" strokeLinecap="round" />
        </svg>
      ),
      onClick: () => {
        setNavSection('reports');
        handleDownloadOcrReport();
      },
    },
    {
      id: 'compliance',
      label: 'Compliance',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <circle cx="10" cy="10" r="7" />
          <path d="m7.5 10 2 2 3.5-3.8" />
        </svg>
      ),
      onClick: () => {
        setNavSection('compliance');
        setShowOcrDetails(true);
      },
    },
    {
      id: 'audit',
      label: 'Audit Log',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="4" y="3.5" width="12" height="13" rx="1.5" />
          <path d="M7 7.5h6M7 10.5h6M7 13.5h4" />
        </svg>
      ),
      onClick: () => {
        setNavSection('audit');
        setShowOcrDetails(true);
      },
    },
    {
      id: 'telemetry',
      label: 'SRE Telemetry',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M2.5 11h3l2-5 3 8 2.5-5 1.5 2h3" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
      onClick: () => {
        setNavSection('telemetry');
        setShowOcrDetails(true);
      },
    },
  ];

  return (
    <SocShell auth={auth} navItems={scannerNavItems} activeNav={navSection} onLogout={onLogout} liveLabel={backendDb}>
      <div className="soc-title-kpi-row">
            <div className="soc-page-title">
              <div className="soc-title-icon">
                <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#f97316" strokeWidth="2">
                  <path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2" />
                  <rect x="6.5" y="8" width="11" height="8" rx="1.5" />
                  <path d="m7 9 5 3.5L17 9" />
                </svg>
              </div>
              <div>
                <h1>Scanner Ingestion Console</h1>
                <p>Scan emails &amp; documents for sensitive KYC data</p>
              </div>
            </div>

            <div className="soc-top-kpis">
              <div className="soc-spark-card">
                <div className="spark-head">
                  <span className="spark-ico spark-ico-orange">
                    <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M4 6V4h2M14 4h2v2M16 14v2h-2M6 16H4v-2M6 10h8" />
                    </svg>
                  </span>
                </div>
                <div className="spark-body">
                  <div>
                    <div className="spark-val">{scansToday.toLocaleString()}</div>
                    <div className="spark-lbl">Scans Today</div>
                    <div className="spark-delta ok">↑ +12%</div>
                  </div>
                  <InteractiveSparkline tone="orange" stroke="#f97316" fill="#fed7aa" unitLabel="vol" />
                </div>
              </div>

              <div className="soc-spark-card">
                <div className="spark-head">
                  <span className="spark-ico spark-ico-red">▲</span>
                </div>
                <div className="spark-body">
                  <div>
                    <div className="spark-val">{highRiskTotal}</div>
                    <div className="spark-lbl">High Risk</div>
                    <div className="spark-delta danger">↑ +1</div>
                  </div>
                  <InteractiveSparkline tone="red" stroke="#ef4444" fill="#fecaca" unitLabel="risk" />
                </div>
              </div>

              <div className="soc-spark-card">
                <div className="spark-head">
                  <span className="spark-ico spark-ico-blue">
                    <svg viewBox="0 0 20 20" width="15" height="15" fill="currentColor">
                      <path d="M10 2 4 4.5v5c0 4 2.5 6.8 6 8.5 3.5-1.7 6-4.5 6-8.5v-5L10 2Z" />
                    </svg>
                  </span>
                </div>
                <div className="spark-body">
                  <div>
                    <div className="spark-val">{complianceScore}%</div>
                    <div className="spark-lbl">Compliance Score</div>
                  </div>
                  <InteractiveSparkline tone="blue" stroke="#2563eb" fill="#bfdbfe" unitLabel="score" />
                </div>
              </div>
            </div>
          </div>

          {error && <p className="soc-alert-err" role="alert">{error}</p>}

          <div className="soc-work-grid">
            {/* LEFT CARD: MAILBOX SCAN + REDACT + ASYNC */}
            <section className="soc-card">
              <div className="soc-card-tabs">
                <button
                  type="button"
                  className={`soc-pill-tab ${leftTab === 'mailbox' ? 'active' : ''}`}
                  onClick={() => setLeftTab('mailbox')}
                >
                  Mailbox Scan
                </button>
                <button
                  type="button"
                  className={`soc-pill-tab ${leftTab === 'redact' ? 'active' : ''}`}
                  onClick={() => setLeftTab('redact')}
                >
                  Safe Redact
                </button>
                <button
                  type="button"
                  className={`soc-pill-tab ${leftTab === 'async' ? 'active' : ''}`}
                  onClick={() => setLeftTab('async')}
                >
                  Async Queue
                </button>
              </div>

              <form onSubmit={handleSyncScan}>
                <div className="soc-field-header">
                  <span className="soc-field-title">
                    <svg viewBox="0 0 20 20" width="16" height="16" fill="#f97316">
                      <path d="M2 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5Zm2 0 6 4 6-4H4Z" />
                    </svg>
                    Email Content / Raw Text
                  </span>
                  <label className="soc-emp-inline">
                    <span>Employee:</span>
                    <input
                      value={scanEmpId}
                      onChange={(e) => setScanEmpId(e.target.value)}
                      required
                    />
                  </label>
                </div>

                <div className="soc-textarea-wrap">
                  <textarea
                    rows={4}
                    value={scanMails}
                    onChange={(e) => setScanMails(e.target.value)}
                    placeholder="Paste email content or upload a file..."
                  />
                  <input
                    ref={textFileInputRef}
                    type="file"
                    accept=".txt,.eml,.csv,.log"
                    className="sr-only"
                    onChange={handleTextFileAttach}
                  />
                  <button
                    type="button"
                    className="soc-clip-btn"
                    title="Attach synthetic text file"
                    onClick={() => textFileInputRef.current?.click()}
                  >
                    <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
                      <path d="m14.5 6.5-6.8 6.8a2.2 2.2 0 0 1-3.1-3.1l7.5-7.5a3.5 3.5 0 0 1 5 5l-7.5 7.5a4.8 4.8 0 0 1-6.8-6.8l6.8-6.8" />
                    </svg>
                  </button>
                </div>

                <div className="soc-btn-row">
                  <button
                    type={leftTab === 'async' ? 'button' : 'submit'}
                    className="soc-btn-orange"
                    disabled={loading}
                    onClick={leftTab === 'async' ? handleAsyncScan : undefined}
                  >
                    {leftTab === 'async' ? 'Queue Async →' : 'Run Scan →'}
                  </button>
                  <button type="button" className="soc-btn-outline" onClick={handleClear} disabled={loading}>
                    Clear
                  </button>
                  <button type="button" className="soc-btn-outline" onClick={handleRedactPreview} disabled={loading}>
                    Safe Redact
                  </button>
                </div>
              </form>

              {leftTab === 'redact' && redactOutput && (
                <div className="soc-redact-preview">
                  <div className="soc-results-head">
                    <strong>Sanitized Preview ({redactOutput.totalRedacted} redacted)</strong>
                    <button type="button" className="soc-mini-btn" onClick={handleCopyRedacted}>
                      {copiedRedact ? 'Copied' : 'Copy Clean'}
                    </button>
                  </div>
                  <pre>{redactOutput.redactedMails.join('\n')}</pre>
                </div>
              )}

              {leftTab === 'async' && asyncJob && (
                <div className="soc-redact-preview">
                  <div className="soc-results-head">
                    <strong>Async Job {asyncJob.id || asyncJob.jobId}</strong>
                    <span className="sev-badge low">{asyncJob.status}</span>
                  </div>
                  {asyncJob.result && (
                    <div className="soc-muted-sm">
                      Risk Score: <b>{asyncJob.result.risk}</b> • Findings: {asyncJob.result.findings.length}
                    </div>
                  )}
                </div>
              )}

              <div className="soc-results-section">
                <div className="soc-results-head">
                  <span className="soc-field-title">
                    <span className="text-orange">▮</span> Scan Results
                  </span>
                  <span className="soc-issues-pill">Found: {filteredFindings.length} Issues</span>
                </div>

                <div className="soc-finding-list">
                  {filteredFindings.map((item, idx) => (
                    <div key={`${item.type}-${idx}`} className="soc-finding-row">
                      <div className="soc-finding-left">
                        <FindingIcon kind={item.icon} />
                        <span className="soc-finding-name">{item.label}</span>
                      </div>
                      <span className="soc-finding-val">{item.value}</span>
                      <span className={`sev-badge ${item.level.toLowerCase()}`}>{item.level}</span>
                    </div>
                  ))}
                </div>
              </div>
            </section>

            {/* RIGHT CARD: OCR SCANNED KYC IMAGE */}
            <section className="soc-card">
              <div className="soc-ocr-head">
                <div className="soc-ocr-title">
                  <span className="soc-ocr-ico">
                    <svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.9">
                      <path d="M3 6V4h3M14 4h3v2M17 14v2h-3M6 16H3v-2M6 10h8" />
                    </svg>
                  </span>
                  <div>
                    <h2>OCR Scanned KYC Image</h2>
                    <p>Upload or scan KYC documents (Aadhaar, PAN, Passport)</p>
                  </div>
                </div>

                <input
                  ref={imageInputRef}
                  type="file"
                  accept="image/*"
                  className="sr-only"
                  onChange={handleImageUpload}
                  disabled={loading}
                />
                <button
                  type="button"
                  className="soc-btn-dark soc-btn-icon"
                  disabled={loading}
                  onClick={() => imageInputRef.current?.click()}
                >
                  <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M6.5 14.5H5a3 3 0 0 1-.4-5.97A4.5 4.5 0 0 1 13.3 7a3.2 3.2 0 0 1 1.2 6.2" />
                    <path d="M10 16v-6m0 0-2 2m2-2 2 2" />
                  </svg>
                  {loading ? 'Scanning...' : 'Upload Image'}
                </button>
              </div>

              <div className="soc-ocr-split">
                <div className={`soc-doc-frame ${ocrScanning ? 'scanning' : ''}`}>
                  <img src={ocrPreview} alt="KYC document scan preview" />
                  {ocrScanning && (
                    <div className="soc-scan-overlay" aria-live="polite">
                      <span className="soc-scan-laser" />
                      <span className="soc-scan-badge">Running Sharp + Tesseract OCR...</span>
                    </div>
                  )}
                </div>

                <div className="soc-detected-box">
                  <div className="soc-detected-head">
                    <span className="soc-shield-red">
                      <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor">
                        <path d="M10 2 4 4.5v5c0 4 2.5 6.8 6 8.5 3.5-1.7 6-4.5 6-8.5v-5L10 2Zm-.8 4.5h1.6v5H9.2v-5Zm0 6.2h1.6v1.6H9.2v-1.6Z" />
                      </svg>
                    </span>
                    <strong>Detected PII</strong>
                  </div>

                  <div className="soc-detected-list">
                    {ocrScanning ? (
                      <div className="soc-detected-empty">
                        Preprocessing image &amp; extracting masked KYC tokens via Sharp + Tesseract...
                      </div>
                    ) : ocrError ? (
                      <div className="soc-detected-empty">
                        OCR failed: {ocrError}
                      </div>
                    ) : displayedOcrFindings.length === 0 ? (
                      <div className="soc-detected-empty">
                        No KYC patterns extracted from this image. Try a sharp front-view Aadhaar or PAN card.
                      </div>
                    ) : (
                      displayedOcrFindings.map((item, idx) => (
                        <div key={`${item.label}-${idx}`} className="soc-detected-item">
                          <FindingIcon kind={item.icon} />
                          <div className="soc-detected-meta">
                            <div className="soc-detected-name">{item.label}</div>
                            <div className="soc-detected-val">{item.value}</div>
                          </div>
                          <span className={`sev-badge ${item.level.toLowerCase()}`}>{item.level}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              <div
                className={`soc-ocr-banner ${
                  ocrError ? 'err' : ocrOutput && ocrOutput.findings.length === 0 ? 'warn' : ''
                }`}
              >
                <span className="soc-check-circle">
                  {ocrScanning ? '…' : ocrError ? '✕' : ocrOutput && ocrOutput.findings.length === 0 ? '!' : '✓'}
                </span>
                <div>
                  <div className="soc-banner-title">
                    {ocrScanning
                      ? 'Analyzing KYC Document with OCR...'
                      : ocrError
                        ? 'OCR Scan Failed'
                        : ocrOutput && ocrOutput.findings.length === 0
                          ? 'OCR Completed — Clean / Unmatched Image'
                          : 'OCR Completed Successfully!'}
                  </div>
                  <div className="soc-banner-sub">
                    {ocrError
                      ? ocrError
                      : `Processed in ${ocrDurationSec}s • ${displayedOcrFindings.length} PII elements detected${
                          ocrOutput
                            ? ` • Confidence ${ocrOutput.confidence}% • Risk +${ocrOutput.risk} (Saved to DB)`
                            : hasUploadedOcr
                              ? ' • Uploading to OCR engine...'
                              : ' (Synthetic Sample)'
                        }`}
                  </div>
                </div>
              </div>

              {showOcrDetails && (
                <div className="soc-redact-preview" style={{ marginTop: 8 }}>
                  <strong>Zero-PII OCR Telemetry:</strong> Raw image buffer &amp; OCR text discarded immediately;{' '}
                  {ocrOutput
                    ? `persisted ${ocrOutput.findings.length} masked findings (Risk ${ocrOutput.risk}).`
                    : 'upload any synthetic KYC image above to run live Sharp + Tesseract OCR.'}
                </div>
              )}

              <div className="soc-ocr-actions">
                <button
                  type="button"
                  className="soc-btn-outline soc-btn-icon"
                  onClick={() => setShowOcrDetails((s) => !s)}
                >
                  <svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                    <path d="M2 10s3-5 8-5 8 5 8 5-3 5-8 5-8-5-8-5Z" />
                    <circle cx="10" cy="10" r="2" />
                  </svg>
                  {showOcrDetails ? 'Hide Details' : 'View Details'}
                </button>
                <button type="button" className="soc-btn-dark soc-btn-icon" onClick={handleDownloadOcrReport}>
                  <svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M10 3v9m0 0-3-3m3 3 3-3M4 15.5h12" />
                  </svg>
                  Download Report
                </button>
              </div>
            </section>
          </div>

          {/* BOTTOM 3 SUMMARY CARDS */}
          <div className="soc-bottom-grid">
            <section className="soc-card soc-mini-card">
              <div className="soc-mini-head">
                <strong>Recent Activity</strong>
                <button type="button" className="soc-link-btn" onClick={() => setShowAllActivity((s) => !s)}>
                  {showAllActivity ? 'Show Less' : 'View All →'}
                </button>
              </div>
              <div className="soc-activity-stack">
                {(showAllActivity ? recentEvents : recentEvents.slice(0, 1)).map((ev, i) => (
                  <div key={`${ev.text}-${i}`} className="soc-activity-row">
                    <span className="soc-live-dot" />
                    <div className="soc-activity-text">
                      <div>{ev.text}</div>
                      <small>{ev.time}</small>
                    </div>
                    <span className={`soc-success-pill ${ev.status === 'Error' ? 'err' : ''}`}>{ev.status}</span>
                  </div>
                ))}
              </div>
            </section>

            <section className="soc-card soc-mini-card">
              <div className="soc-mini-head">
                <strong>Compliance Posture</strong>
              </div>
              <div className="soc-posture-mini">
                <svg width="62" height="62" viewBox="0 0 64 64" className="soc-posture-ring">
                  <circle cx="32" cy="32" r="26" fill="none" stroke="#e2e8f0" strokeWidth="6" />
                  <circle
                    cx="32"
                    cy="32"
                    r="26"
                    fill="none"
                    stroke={postureToneColor}
                    strokeWidth="6"
                    strokeLinecap="round"
                    strokeDasharray="163"
                    strokeDashoffset={ringDashOffset}
                    transform="rotate(-90 32 32)"
                    className="soc-ring-progress"
                  />
                  <text x="32" y="36" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
                    {complianceScore}%
                  </text>
                </svg>
                <div>
                  <div className="soc-grade-title" style={{ color: postureToneColor }}>
                    Grade: {complianceGrade}
                  </div>
                  <div className="soc-muted-sm">
                    {complianceGrade === 'A' ? 'All controls healthy' : `Active exposure risk ${activeRisk}`}
                  </div>
                </div>
                <InteractiveSparkline tone="green" stroke={postureToneColor} fill="#bbf7d0" className="spark-svg-sm" unitLabel="ok" />
              </div>
            </section>

            <section className="soc-card soc-mini-card">
              <div className="soc-mini-head">
                <strong>⚡ Blast Radius Risk</strong>
                {hoveredBar && (
                  <span className="soc-bar-tip">
                    {hoveredBar.label}: {hoveredBar.val}
                  </span>
                )}
              </div>
              <div className="soc-blast-mini">
                <div>
                  <div
                    className="soc-risk-low"
                    style={{
                      color:
                        blastStatusLabel === 'High'
                          ? '#dc2626'
                          : blastStatusLabel === 'Moderate'
                            ? '#d97706'
                            : '#16a34a',
                    }}
                  >
                    {blastStatusLabel}
                  </div>
                  <div className="soc-muted-sm">Current exposure: {exposedRecordsK}K records</div>
                </div>
                <svg viewBox="0 0 74 44" width="84" height="48" className="soc-bars-svg" aria-label="Exposure bar chart">
                  {blastBars.map((bar, i) => {
                    const isActive = hoveredBar?.label === bar.label || (bar.accent && !hoveredBar);
                    return (
                      <rect
                        key={bar.label}
                        x={bar.x}
                        y={bar.y}
                        width={bar.accent ? 8 : 7}
                        height={bar.h}
                        rx="2"
                        fill={isActive ? '#f97316' : '#cbd5e1'}
                        className="soc-anim-bar"
                        style={{ animationDelay: `${i * 60}ms` }}
                        onMouseEnter={() => setHoveredBar(bar)}
                        onMouseLeave={() => setHoveredBar(null)}
                      />
                    );
                  })}
                </svg>
              </div>
            </section>
      </div>
    </SocShell>
  );
}
