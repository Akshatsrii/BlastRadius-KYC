import { useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api';
import InteractiveSparkline from './InteractiveSparkline';
import MfaPanel from './MfaPanel';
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
  { x: 2, y: 22, h: 20, label: 'Profile' },
  { x: 14, y: 14, h: 28, label: 'Aadhaar' },
  { x: 26, y: 24, h: 18, label: 'PAN' },
  { x: 38, y: 20, h: 22, label: 'Bank' },
  { x: 50, y: 10, h: 32, label: 'Vault' },
  { x: 62, y: 2, h: 40, label: 'Total', accent: true },
];

async function compressImageForOcr(file) {
  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Failed to read selected file'));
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

/**
 * Authenticated Customer KYC Verification & Document Compliance Portal.
 * All actions persist in Neon Postgres / Redis and sync live to Admin Console.
 */
export default function UserPortal({ auth, onLogout, onMfaEnabled, onProfileUpdated }) {
  const [navSection, setNavSection] = useState('digilocker');
  const [leftTab, setLeftTab] = useState('digilocker'); // digilocker | kyc | inspect | security
  const [profileData, setProfileData] = useState(null);
  const [digiConfig, setDigiConfig] = useState(null);
  const [digiSession, setDigiSession] = useState(null);
  const [digiFullName, setDigiFullName] = useState(auth.fullName || auth.username);
  const [digiPan, setDigiPan] = useState('');
  const [digiAadhaar, setDigiAadhaar] = useState('');

  const [fullName, setFullName] = useState(auth.fullName || auth.username);
  const [accountNumber, setAccountNumber] = useState('');
  const [ifscCode, setIfscCode] = useState('');
  const [ifscLookup, setIfscLookup] = useState(null);
  const [panNumber, setPanNumber] = useState('');
  const [aadhaarNumber, setAadhaarNumber] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [verifyNotice, setVerifyNotice] = useState('');

  const [scanMails, setScanMails] = useState('');
  const [scanOutput, setScanOutput] = useState(null);
  const [redactOutput, setRedactOutput] = useState(null);
  const [copiedRedact, setCopiedRedact] = useState(false);

  const [ocrPreview, setOcrPreview] = useState('/assets/aadhaar-demo.png');
  const [ocrOutput, setOcrOutput] = useState(null);
  const [hasUploadedOcr, setHasUploadedOcr] = useState(false);
  const [ocrError, setOcrError] = useState('');
  const [ocrScanning, setOcrScanning] = useState(false);
  const [ocrDurationSec, setOcrDurationSec] = useState('1.2');
  const [showOcrDetails, setShowOcrDetails] = useState(false);
  const [showAllActivity, setShowAllActivity] = useState(false);
  const [backendDb, setBackendDb] = useState('Live');
  const [hoveredBar, setHoveredBar] = useState(null);

  const [actionsCount, setActionsCount] = useState(1);
  const [recentEvents, setRecentEvents] = useState([
    { text: `Signed in as ${auth.fullName || auth.username}`, time: 'Just now', status: 'Active' },
  ]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const imageInputRef = useRef(null);
  const textFileInputRef = useRef(null);
  const onProfileUpdatedRef = useRef(onProfileUpdated);
  onProfileUpdatedRef.current = onProfileUpdated;

  useEffect(() => {
    let active = true;
    Promise.all([
      apiRequest('/health').catch(() => null),
      apiRequest('/profile/me', auth.token).catch(() => null),
      apiRequest('/digilocker/status', auth.token).catch(() => null),
    ]).then(([healthRes, profRes, digiRes]) => {
      if (!active) return;
      if (healthRes?.data?.database) {
        const cacheTag = healthRes.data.cache?.backend === 'redis' ? 'Redis' : 'Live';
        setBackendDb(`${cacheTag} • ${healthRes.data.database === 'neon-postgres' ? 'Postgres' : 'DB'}`);
      }
      if (digiRes?.data) {
        setDigiConfig(digiRes.data);
      }
      if (profRes?.data) {
        setProfileData(profRes.data);
        if (profRes.data.fullName) {
          setFullName(profRes.data.fullName);
          setDigiFullName(profRes.data.fullName);
        }
        onProfileUpdatedRef.current?.(profRes.data);
        if (profRes.data.latestScan) {
          setScanOutput(profRes.data.latestScan);
        }
      }
    });
    return () => {
      active = false;
    };
  }, [auth.token]);

  const handleIfscChange = async (val) => {
    const clean = val.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 11);
    setIfscCode(clean);
    if (/^[A-Z]{4}0[A-Z0-9]{6}$/.test(clean)) {
      try {
        const { data } = await apiRequest(`/banking/ifsc/${encodeURIComponent(clean)}`, auth.token);
        setIfscLookup(data);
      } catch {
        setIfscLookup(null);
      }
    } else {
      setIfscLookup(null);
    }
  };

  const handleStartDigilocker = () =>
    runAction(async () => {
      const { data } = await apiRequest('/digilocker/authorize', auth.token, { method: 'POST' });
      if (data.mode === 'live-digilocker' && data.authorizeUrl) {
        window.location.assign(data.authorizeUrl);
        return;
      }
      setDigiSession(data);
    });

  const handleSandboxDigilockerSubmit = (e) => {
    e.preventDefault();
    if (!digiSession?.state) {
      setError('Start a DigiLocker PKCE consent session first.');
      return;
    }
    runAction(async () => {
      const { data } = await apiRequest('/digilocker/sandbox-verify', auth.token, {
        method: 'POST',
        body: JSON.stringify({
          state: digiSession.state,
          fullName: digiFullName,
          panNumber: digiPan,
          aadhaarNumber: digiAadhaar,
        }),
      });
      setProfileData((prev) => ({
        ...(prev || {}),
        fullName: data.profile.fullName,
        profile: { ...(prev?.profile || {}), ...data.profile },
      }));
      setFullName(data.profile.fullName);
      onProfileUpdatedRef.current?.(data.profile);
      setDigiSession(null);
      setDigiPan('');
      setDigiAadhaar('');
      setVerifyNotice('DigiLocker e-KYC documents pulled and verified (zero raw PII stored).');
      setActionsCount((c) => c + 1);
      setRecentEvents((prev) => [
        {
          text: `DigiLocker e-KYC verified (${data.digilockerDocs?.length || 2} issued docs)`,
          time: 'Just now',
          status: 'Verified',
        },
        ...prev.slice(0, 4),
      ]);
    });
  };

  async function runAction(fn) {
    setError('');
    setVerifyNotice('');
    setLoading(true);
    try {
      await fn();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const handleProfileVerify = (e) => {
    e.preventDefault();
    runAction(async () => {
      const { data } = await apiRequest('/profile/verify', auth.token, {
        method: 'POST',
        body: JSON.stringify({
          fullName,
          accountNumber,
          ifscCode,
          panNumber,
          aadhaarNumber,
          phoneNumber,
        }),
      });
      setProfileData((prev) => ({
        ...(prev || {}),
        fullName: data.profile.fullName,
        profile: { ...(prev?.profile || {}), ...data.profile },
      }));
      onProfileUpdatedRef.current?.(data.profile);
      setAccountNumber('');
      setIfscCode('');
      setIfscLookup(null);
      setPanNumber('');
      setAadhaarNumber('');
      setPhoneNumber('');
      setVerifyNotice(
        `Bank account (${data.profile.bankName} ••${data.profile.accountLast4}) verified via ${data.mode} (${data.profile.pennyDropRef}).`
      );
      setActionsCount((c) => c + 1);
      setRecentEvents((prev) => [
        {
          text: `Bank ${data.profile.bankName} (••••${data.profile.accountLast4}) verified — Name Match ${data.profile.nameMatchScore}%`,
          time: 'Just now',
          status: data.kycStatus === 'flagged' ? 'Flagged' : 'Verified',
        },
        ...prev.slice(0, 4),
      ]);
    });
  };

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
        body: JSON.stringify({ employeeId: auth.username, mails }),
      });
      setScanOutput(data);
      setActionsCount((c) => c + 1);
      const highCnt = data.findings.filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
      setRecentEvents((prev) => [
        {
          text: `Document text check completed — ${data.findings.length} exposure flags (High: ${highCnt})`,
          time: 'Just now',
          status: 'Synced',
        },
        ...prev.slice(0, 4),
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
      setLeftTab('inspect');
      setCopiedRedact(false);
    });

  const handleClear = () => {
    setScanMails('');
    setRedactOutput(null);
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
          body: JSON.stringify({ employeeId: auth.username, imageBase64: base64 }),
        });
        const elapsed = ((performance.now() - t0) / 1000).toFixed(1);
        setOcrDurationSec(elapsed);
        setOcrOutput(data);
        setActionsCount((c) => c + 1);
        const highCnt = data.findings.filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
        setRecentEvents((prev) => [
          {
            text: `Document OCR verified — ${data.findings.length} PII items detected (Conf: ${data.confidence}%, High: ${highCnt})`,
            time: 'Just now',
            status: 'Persisted',
          },
          ...prev.slice(0, 4),
        ]);
      } catch (err) {
        setOcrError(err.message || 'Document OCR processing failed');
        setRecentEvents((prev) => [
          { text: `Document upload error: ${err.message}`, time: 'Just now', status: 'Error' },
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
      accountUser: auth.username,
      fullName: profileData?.fullName || auth.fullName || auth.username,
      generatedAt: new Date().toISOString(),
      kycProfileStatus: profileData?.profile?.kycStatus || 'pending',
      ocrConfidence: ocrOutput?.confidence ?? 94,
      riskScore: ocrOutput?.risk ?? scanOutput?.risk ?? 0,
      findings: (ocrOutput?.findings || scanOutput?.findings || []).map((f) => ({
        type: f.type,
        weight: f.weight,
        severity: f.severity,
      })),
      note: 'Zero-PII audit summary (raw document bytes & plaintext credentials discarded)',
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `blastradius-kyc-${auth.username}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const displayName = profileData?.fullName || auth.fullName || auth.username;
  const savedProfile = profileData?.profile;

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
    : [];

  const displayedOcrFindings = hasUploadedOcr
    ? (ocrOutput?.findings || []).map((f) => {
        const meta = FINDING_META[f.type] || { label: f.type, masked: 'Masked in Vault', level: 'Medium', icon: 'card' };
        return { label: meta.label, value: `${meta.masked} (+${f.weight} risk)`, level: meta.level, icon: meta.icon };
      })
    : [
        { label: 'Aadhaar Number', value: 'XXXX-XXXX-1234', level: 'High', icon: 'id' },
        { label: 'PAN Number', value: 'ABCDE••••F', level: 'Medium', icon: 'card' },
        { label: 'Date of Birth', value: 'XX/XX/XXXX', level: 'Low', icon: 'card' },
      ];

  const activeFindings = [...(scanOutput?.findings || []), ...(ocrOutput?.findings || [])];
  const liveHighCount = activeFindings.filter((f) => (FINDING_META[f.type]?.level || 'Medium') === 'High').length;
  const activeRisk = ocrOutput?.risk ?? scanOutput?.risk ?? 0;
  const complianceScore =
    activeRisk > 0
      ? Math.max(42, Number((100 - activeRisk * 1.15).toFixed(1)))
      : savedProfile?.accountVerified
        ? 99.4
        : 98.7;
  const complianceGrade =
    complianceScore >= 90 ? 'A' : complianceScore >= 75 ? 'B' : complianceScore >= 60 ? 'C' : 'D';
  const ringDashOffset = Math.round(163 - (163 * complianceScore) / 100);
  const postureToneColor = complianceScore >= 90 ? '#16a34a' : complianceScore >= 75 ? '#d97706' : '#dc2626';
  const blastStatusLabel = activeRisk >= 20 ? 'High' : activeRisk >= 10 ? 'Moderate' : 'Low';
  const exposedRecordsK = ((1200 + activeRisk * 45) / 1000).toFixed(1);

  const blastBars = BASE_BARS.map((b, i) => {
    const scaleFactor = activeRisk > 0 ? Math.min(1.25, 0.75 + activeRisk / 35) : 1;
    const h = Math.min(42, Math.max(6, Math.round(b.h * scaleFactor)));
    const recCount = Math.round((120 + i * 95) * (1 + activeRisk / 20));
    return {
      ...b,
      h,
      y: 44 - h,
      val: b.accent ? `${exposedRecordsK}K rec` : `${recCount} rec`,
    };
  });

  const userNavItems = [
    {
      id: 'digilocker',
      label: 'DigiLocker e-KYC',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M5 14a3.5 3.5 0 0 1-.5-6.95A5 5 0 0 1 14 6.5a3.5 3.5 0 0 1 .5 6.95" />
          <path d="m8 12.5 2 2 3.5-3.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
      onClick: () => {
        setNavSection('digilocker');
        setLeftTab('digilocker');
      },
    },
    {
      id: 'kyc',
      label: 'Bank & IFSC Verify',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M10 2 4 5v5c0 4 2.5 6.8 6 8 3.5-1.2 6-4 6-8V5l-6-3Z" />
          <path d="m7.5 10 1.8 1.8 3.4-3.6" />
        </svg>
      ),
      onClick: () => {
        setNavSection('kyc');
        setLeftTab('kyc');
      },
    },
    {
      id: 'ocr',
      label: 'Upload Document',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="3" y="4.5" width="14" height="11" rx="2" />
          <path d="m4 13 4-4 3 3 2-2 3 3" />
        </svg>
      ),
      onClick: () => {
        setNavSection('ocr');
        imageInputRef.current?.click();
      },
    },
    {
      id: 'inspect',
      label: 'Text & Redact Check',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="2.5" y="4.5" width="15" height="11" rx="2" />
          <path d="m3.5 6 6.5 4.5L16.5 6" />
        </svg>
      ),
      onClick: () => {
        setNavSection('inspect');
        setLeftTab('inspect');
      },
    },
    {
      id: 'security',
      label: 'Security & MFA',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="4" y="8" width="12" height="9" rx="2" />
          <path d="M7 8V6a3 3 0 0 1 6 0v2" />
        </svg>
      ),
      onClick: () => {
        setNavSection('security');
        setLeftTab('security');
      },
    },
    {
      id: 'reports',
      label: 'Download Summary',
      icon: (
        <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M10 3v9m0 0-3-3m3 3 3-3M4 15.5h12" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ),
      onClick: () => {
        setNavSection('reports');
        handleDownloadOcrReport();
      },
    },
  ];

  return (
    <SocShell
      auth={{ ...auth, fullName: displayName }}
      navItems={userNavItems}
      activeNav={navSection}
      onLogout={onLogout}
      liveLabel={backendDb}
    >
      <div className="soc-title-kpi-row">
        <div className="soc-page-title">
          <div className="soc-title-icon">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#f97316" strokeWidth="2">
              <path d="M12 3 4.5 6v5.5c0 4.8 3.2 9.1 7.5 10.5 4.3-1.4 7.5-5.7 7.5-10.5V6L12 3Z" />
              <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <h1>Welcome, {displayName}</h1>
            <p>
              KYC &amp; Account Verification Portal &bull;{' '}
              <span className="text-orange" style={{ fontWeight: 700 }}>
                {savedProfile?.accountVerified ? 'Account Verified' : 'Verification Pending'}
              </span>
            </p>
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
                <div className="spark-val">{actionsCount}</div>
                <div className="spark-lbl">Session Checks</div>
                <div className="spark-delta ok">Synced Live</div>
              </div>
              <InteractiveSparkline tone="orange" stroke="#f97316" fill="#fed7aa" unitLabel="checks" />
            </div>
          </div>

          <div className="soc-spark-card">
            <div className="spark-head">
              <span className="spark-ico spark-ico-red">▲</span>
            </div>
            <div className="spark-body">
              <div>
                <div className="spark-val">{liveHighCount}</div>
                <div className="spark-lbl">High Risk Alerts</div>
                <div className="spark-delta danger">Risk: {activeRisk}</div>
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
      {verifyNotice && <p className="sim-banner" role="status" style={{ marginBottom: 14 }}>{verifyNotice}</p>}

      <div className="soc-work-grid">
        {/* LEFT CARD: DIGILOCKER / BANKING VERIFICATION / TEXT CHECK / SECURITY */}
        <section className="soc-card">
          <div className="kyc-progress-strip">
            <div className={`kyc-step-pill ${savedProfile?.digilockerVerified ? 'done' : ''}`}>
              <span>1. DigiLocker e-KYC</span>
              <strong>{savedProfile?.digilockerVerified ? 'Verified ✓' : 'Pending'}</strong>
            </div>
            <div className={`kyc-step-pill ${savedProfile?.bankingVerified ? 'done' : ''}`}>
              <span>2. Bank IFSC &amp; Penny-Drop</span>
              <strong>
                {savedProfile?.bankingVerified
                  ? `Verified (${savedProfile.nameMatchScore ?? 100}% Match)`
                  : 'Pending'}
              </strong>
            </div>
          </div>

          <div className="soc-card-tabs">
            <button
              type="button"
              className={`soc-pill-tab ${leftTab === 'digilocker' ? 'active' : ''}`}
              onClick={() => setLeftTab('digilocker')}
            >
              DigiLocker e-KYC
            </button>
            <button
              type="button"
              className={`soc-pill-tab ${leftTab === 'kyc' ? 'active' : ''}`}
              onClick={() => setLeftTab('kyc')}
            >
              Bank &amp; IFSC Verify
            </button>
            <button
              type="button"
              className={`soc-pill-tab ${leftTab === 'inspect' ? 'active' : ''}`}
              onClick={() => setLeftTab('inspect')}
            >
              Message &amp; Redact
            </button>
            <button
              type="button"
              className={`soc-pill-tab ${leftTab === 'security' ? 'active' : ''}`}
              onClick={() => setLeftTab('security')}
            >
              Security &amp; MFA
            </button>
          </div>

          {leftTab === 'digilocker' && (
            <div className="digi-panel">
              <div className="digi-steps-bar" aria-label="DigiLocker verification stages">
                <div className={`digi-stage ${digiSession || savedProfile?.digilockerVerified ? 'active' : ''}`}>
                  <span>01</span> PKCE Consent
                </div>
                <div className={`digi-stage ${savedProfile?.digilockerVerified ? 'active' : ''}`}>
                  <span>02</span> UIDAI &amp; PAN Pull
                </div>
                <div className={`digi-stage ${savedProfile?.bankingVerified ? 'active' : ''}`}>
                  <span>03</span> Bank Cross-Match
                </div>
              </div>

              <div className="digi-hero-box">
                <div>
                  <strong>
                    DigiLocker Identity &amp; Document Verification{' '}
                    <span className="digi-mode-tag">
                      {digiConfig?.mode === 'live-digilocker' ? 'Live OAuth2 PKCE' : 'Sandbox PKCE'}
                    </span>
                  </strong>
                  <p className="soc-muted-sm" style={{ margin: '4px 0 0' }}>
                    Authorize DigiLocker via OAuth 2.0 PKCE (S256) to pull verified Aadhaar &amp; PAN records
                    without storing raw PII.
                  </p>
                </div>
                <button
                  type="button"
                  className="soc-btn-orange"
                  onClick={handleStartDigilocker}
                  disabled={loading}
                >
                  {savedProfile?.digilockerVerified ? 'Re-Sync DigiLocker ↻' : 'Verify with DigiLocker →'}
                </button>
              </div>

              {digiSession && (
                <form onSubmit={handleSandboxDigilockerSubmit} className="digi-consent-box">
                  <div className="soc-results-head" style={{ marginBottom: 6 }}>
                    <strong>DigiLocker Consent Session Ready (PKCE S256)</strong>
                    <span className="soc-issues-pill">TTL: 5m</span>
                  </div>
                  <p className="soc-muted-sm" style={{ margin: '0 0 8px' }}>
                    PKCE Challenge: <code>{String(digiSession.codeChallenge).slice(0, 18)}…</code>
                  </p>
                  <div className="user-form-grid">
                    <label>
                      Legal Name (as on DigiLocker Aadhaar)
                      <input
                        value={digiFullName}
                        onChange={(e) => setDigiFullName(e.target.value)}
                        placeholder="e.g. Priya Nair"
                        required
                      />
                    </label>
                    <label>
                      PAN Number (for PANCR pull)
                      <input
                        value={digiPan}
                        onChange={(e) => setDigiPan(e.target.value.toUpperCase())}
                        placeholder="e.g. ABCDE1234F"
                        maxLength={10}
                        required
                      />
                    </label>
                    <label>
                      Aadhaar Number (Verhoeff Check)
                      <input
                        value={digiAadhaar}
                        onChange={(e) => setDigiAadhaar(e.target.value)}
                        placeholder="12-digit test Aadhaar"
                        maxLength={14}
                        required
                      />
                    </label>
                  </div>
                  <button type="submit" className="soc-btn-dark" style={{ marginTop: 10, width: '100%' }} disabled={loading}>
                    Authorize Consent &amp; Pull e-Docs ✓
                  </button>
                </form>
              )}

              {savedProfile?.digilockerVerified && (
                <div className="soc-redact-preview">
                  <div className="soc-results-head" style={{ marginBottom: 6 }}>
                    <strong>DigiLocker Verified: {savedProfile.digilockerName}</strong>
                    <span className="soc-success-pill">PKCE Verified</span>
                  </div>
                  <div className="digi-doc-list">
                    {(savedProfile.digilockerDocs || []).map((doc, idx) => (
                      <div key={`${doc.uri || doc.docType}-${idx}`} className="digi-doc-row">
                        <div>
                          <strong>
                            {doc.name || doc.docType}
                            {doc.maskedId && <span className="digi-masked-chip">{doc.maskedId}</span>}
                          </strong>
                          <small>{doc.issuer} &bull; {doc.uri}</small>
                        </div>
                        <span className="soc-success-pill">Issued ✓</span>
                      </div>
                    ))}
                  </div>
                  {!savedProfile.bankingVerified && (
                    <button
                      type="button"
                      className="soc-btn-orange"
                      style={{ marginTop: 10, width: '100%' }}
                      onClick={() => {
                        setLeftTab('kyc');
                        setNavSection('kyc');
                      }}
                    >
                      Next Step: Verify Bank Account &amp; IFSC →
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {leftTab === 'kyc' && (
            <>
              {savedProfile?.accountVerified && (
                <div className="soc-redact-preview" style={{ marginBottom: 14 }}>
                  <div className="soc-results-head" style={{ marginBottom: 6 }}>
                    <strong>Encrypted Banking &amp; KYC Vault Record</strong>
                    <span className="soc-success-pill">
                      {savedProfile.kycStatus === 'flagged' ? 'Name Mismatch Flag' : 'AES-256-GCM'}
                    </span>
                  </div>
                  <div className="user-vault-grid">
                    <div className="user-vault-item">
                      <span>Bank &amp; Branch</span>
                      <strong>{savedProfile.bankName || 'Verified Bank'}</strong>
                    </div>
                    <div className="user-vault-item">
                      <span>Account / IFSC</span>
                      <strong>••••{savedProfile.accountLast4} / {savedProfile.ifscMasked}</strong>
                    </div>
                    <div className="user-vault-item">
                      <span>Penny-Drop Ref</span>
                      <strong>{savedProfile.pennyDropRef || 'IMPS-VERIFIED'}</strong>
                    </div>
                    <div className="user-vault-item">
                      <span>DigiLocker Name Match</span>
                      <strong>{savedProfile.nameMatchScore ?? 100}%</strong>
                      <div className="match-meter-track" aria-hidden="true">
                        <div
                          className={`match-meter-fill ${
                            (savedProfile.nameMatchScore ?? 100) >= 80
                              ? 'ok'
                              : (savedProfile.nameMatchScore ?? 100) >= 60
                                ? 'warn'
                                : 'bad'
                          }`}
                          style={{ width: `${savedProfile.nameMatchScore ?? 100}%` }}
                        />
                      </div>
                    </div>
                  </div>
                </div>
              )}

              <form onSubmit={handleProfileVerify} className="user-kyc-form">
                <div className="user-form-grid">
                  <label>
                    Account Holder Legal Name
                    <input
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Full name as on bank passbook"
                      required
                    />
                  </label>
                  <label>
                    Mobile Number
                    <input
                      value={phoneNumber}
                      onChange={(e) => setPhoneNumber(e.target.value)}
                      placeholder="10-digit mobile (optional)"
                      inputMode="numeric"
                    />
                  </label>
                  <label>
                    Bank Account Number
                    <input
                      value={accountNumber}
                      onChange={(e) => setAccountNumber(e.target.value)}
                      placeholder="9 to 18 digits (encrypted on save)"
                      inputMode="numeric"
                      required
                    />
                  </label>
                  <label>
                    IFSC Code (Live Bank Lookup)
                    <input
                      value={ifscCode}
                      onChange={(e) => handleIfscChange(e.target.value)}
                      placeholder="e.g. SBIN0001234"
                      maxLength={11}
                      required
                    />
                    {ifscLookup && (
                      <div className="ifsc-card-preview">
                        <div className="ifsc-resolved-note">
                          ✓ {ifscLookup.bankName} — {ifscLookup.branchName}
                          {ifscLookup.city ? `, ${ifscLookup.city}` : ''}
                        </div>
                        {ifscLookup.rails && (
                          <div className="ifsc-rails-row">
                            {ifscLookup.rails.imps && <span>IMPS ✓</span>}
                            {ifscLookup.rails.neft && <span>NEFT ✓</span>}
                            {ifscLookup.rails.rtgs && <span>RTGS ✓</span>}
                            {ifscLookup.rails.upi && <span>UPI ✓</span>}
                          </div>
                        )}
                      </div>
                    )}
                  </label>
                  {!savedProfile?.digilockerVerified && (
                    <>
                      <label>
                        PAN Number
                        <input
                          value={panNumber}
                          onChange={(e) => setPanNumber(e.target.value.toUpperCase())}
                          placeholder="e.g. ABCDE1234F"
                          maxLength={10}
                          required
                        />
                      </label>
                      <label>
                        Aadhaar Number (Verhoeff Check)
                        <input
                          value={aadhaarNumber}
                          onChange={(e) => setAadhaarNumber(e.target.value)}
                          placeholder="12-digit test Aadhaar"
                          maxLength={14}
                          required
                        />
                      </label>
                    </>
                  )}
                </div>

                <button type="submit" className="soc-btn-orange" style={{ width: '100%' }} disabled={loading}>
                  {loading ? 'Verifying Bank & IFSC...' : 'Verify Bank Account & Save to Vault →'}
                </button>
              </form>
            </>
          )}

          {leftTab === 'inspect' && (
            <>
              <form onSubmit={handleSyncScan}>
                <div className="soc-field-header">
                  <span className="soc-field-title">Document / Email Text Check</span>
                  <span className="soc-muted-sm">Account: {auth.username}</span>
                </div>

                <div className="soc-textarea-wrap">
                  <textarea
                    rows={4}
                    value={scanMails}
                    onChange={(e) => setScanMails(e.target.value)}
                    placeholder="Paste message text or attach a synthetic document to check for unmasked KYC leaks..."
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
                  <button type="submit" className="soc-btn-orange" disabled={loading}>
                    Check Exposure →
                  </button>
                  <button type="button" className="soc-btn-outline" onClick={handleClear} disabled={loading}>
                    Clear
                  </button>
                  <button type="button" className="soc-btn-outline" onClick={handleRedactPreview} disabled={loading}>
                    Safe Redact
                  </button>
                </div>
              </form>

              {redactOutput && (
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

              <div className="soc-results-section">
                <div className="soc-results-head">
                  <span className="soc-field-title">
                    <span className="text-orange">▮</span> Exposure Results
                  </span>
                  <span className="soc-issues-pill">Found: {displayedMailboxFindings.length} Issues</span>
                </div>
                <div className="soc-finding-list">
                  {displayedMailboxFindings.length === 0 ? (
                    <div className="soc-muted-sm">Run a text check above to inspect for unmasked PII.</div>
                  ) : (
                    displayedMailboxFindings.map((item, idx) => (
                      <div key={`${item.type}-${idx}`} className="soc-finding-row">
                        <div className="soc-finding-left">
                          <FindingIcon kind={item.icon} />
                          <span className="soc-finding-name">{item.label}</span>
                        </div>
                        <span className="soc-finding-val">{item.value}</span>
                        <span className={`sev-badge ${item.level.toLowerCase()}`}>{item.level}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}

          {leftTab === 'security' && (
            <MfaPanel
              token={auth.token}
              initialEnabled={auth.mfaEnabled}
              onEnabled={onMfaEnabled}
              onPasswordRotated={onLogout}
            />
          )}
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
                <h2>Upload &amp; Verify KYC Documents</h2>
                <p>Upload Aadhaar, PAN, or Passport images for instant OCR verification</p>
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
              {loading ? 'Scanning...' : 'Upload Document'}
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
                <strong>Detected KYC Fields</strong>
              </div>

              <div className="soc-detected-list">
                {ocrScanning ? (
                  <div className="soc-detected-empty">
                    Preprocessing image &amp; extracting masked KYC tokens via Sharp + Tesseract...
                  </div>
                ) : ocrError ? (
                  <div className="soc-detected-empty">OCR failed: {ocrError}</div>
                ) : displayedOcrFindings.length === 0 ? (
                  <div className="soc-detected-empty">
                    No KYC patterns matched this document. Upload a clear front-facing Aadhaar, PAN, or Passport image.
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
                      : 'Document Verification Complete!'}
              </div>
              <div className="soc-banner-sub">
                {ocrError
                  ? ocrError
                  : `Processed in ${ocrDurationSec}s • ${displayedOcrFindings.length} fields detected${
                      ocrOutput
                        ? ` • Confidence ${ocrOutput.confidence}% • Risk +${ocrOutput.risk} (Synced to Admin)`
                        : hasUploadedOcr
                          ? ' • Uploading to OCR engine...'
                          : ' (Demo Sample Card)'
                    }`}
              </div>
            </div>
          </div>

          {showOcrDetails && (
            <div className="soc-redact-preview" style={{ marginTop: 8 }}>
              <strong>Zero-PII OCR Telemetry:</strong> Raw image buffer &amp; OCR text are discarded immediately in
              memory;{' '}
              {ocrOutput
                ? `persisted ${ocrOutput.findings.length} masked findings under ${auth.username} (Risk ${ocrOutput.risk}).`
                : 'upload any Aadhaar, PAN, or Passport image above to verify live.'}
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
              Download Summary
            </button>
          </div>
        </section>
      </div>

      {/* BOTTOM 3 SUMMARY CARDS */}
      <div className="soc-bottom-grid">
        <section className="soc-card soc-mini-card">
          <div className="soc-mini-head">
            <strong>Recent Verification Activity</strong>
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
            <strong>KYC Compliance Posture</strong>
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
                {complianceGrade === 'A' ? 'All KYC controls verified' : `Active exposure risk ${activeRisk}`}
              </div>
            </div>
            <InteractiveSparkline tone="green" stroke={postureToneColor} fill="#bbf7d0" className="spark-svg-sm" unitLabel="ok" />
          </div>
        </section>

        <section className="soc-card soc-mini-card">
          <div className="soc-mini-head">
            <strong>⚡ Account Exposure Risk</strong>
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
              <div className="soc-muted-sm">Exposure reach: {exposedRecordsK}K records</div>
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
