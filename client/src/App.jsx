import { useCallback, useEffect, useRef, useState } from 'react';
import { apiRequest } from './api';
import UserPortal from './components/UserPortal';
import AdminConsole from './components/AdminConsole';
import ClerkAuthBox, { ClerkSessionBridge } from './components/ClerkAuthBox';

const OTP_CHANNEL_LABELS = {
  'smtp-email': 'Gmail / SMTP Live',
  'brevo-email': 'Brevo Email Live',
  'resend-email': 'Resend Email Live',
  'demo-sandbox': 'Sandbox Preview',
};

export default function App({ clerkEnabled = false, otpChannelHint = 'demo-sandbox' }) {
  const [auth, setAuth] = useState(null); // { token, role, username, fullName }
  const clerkSignOutRef = useRef(null);
  const [portalMode, setPortalMode] = useState('customer'); // 'customer' | 'admin'
  const [authMode, setAuthMode] = useState('login'); // 'login' | 'otp' | 'register'
  const [regFullName, setRegFullName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regOtp, setRegOtp] = useState('');
  const [otpPreview, setOtpPreview] = useState(null);
  const [otpSending, setOtpSending] = useState(false);
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loginOtp, setLoginOtp] = useState('');
  const [mfaChallenge, setMfaChallenge] = useState(false);
  const [tab, setTab] = useState('exposure');
  const [rows, setRows] = useState([]);
  const [adminUsers, setAdminUsers] = useState([]);
  const [autoSync, setAutoSync] = useState(true);
  const [tasks, setTasks] = useState([]);
  const [taskStatus, setTaskStatus] = useState('pending');
  const [compliance, setCompliance] = useState(null);
  const [auditVerify, setAuditVerify] = useState(null);
  const [auditProof, setAuditProof] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [auditAlerts, setAuditAlerts] = useState(null);
  const [health, setHealth] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [cacheStatus, setCacheStatus] = useState('');
  const [selectedGraph, setSelectedGraph] = useState(null);
  const [simulation, setSimulation] = useState(null);
  const [cutEdges, setCutEdges] = useState([]);
  const [selectedHistory, setSelectedHistory] = useState(null);
  const [search, setSearch] = useState('');

  const [draftResult, setDraftResult] = useState(null);
  const [ragQuery, setRagQuery] = useState('');
  const [ragMatches, setRagMatches] = useState([]);

  const [edgeTo, setEdgeTo] = useState('drive:branch-loans-2026');
  const [edgeRecords, setEdgeRecords] = useState('1500');

  const [error, setError] = useState('');
  const [digiNotice, setDigiNotice] = useState(() => {
    if (typeof window === 'undefined') return '';
    const params = new URLSearchParams(window.location.search);
    return params.get('digilocker') === 'verified'
      ? 'DigiLocker e-KYC verification completed. Sign in to view your updated KYC profile.'
      : '';
  });
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!digiNotice || typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    if (params.has('digilocker')) {
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, [digiNotice]);

  async function loadAdminData(token, statusFilter = taskStatus) {
    const [riskRes, taskRes, compRes, verifyRes, proofRes, logsRes, alertsRes, healthRes, metricsRes, usersRes] =
      await Promise.all([
        apiRequest('/risk', token),
        apiRequest(`/tasks?status=${encodeURIComponent(statusFilter)}`, token),
        apiRequest('/compliance/posture', token),
        apiRequest('/audit/verify', token),
        apiRequest('/audit/proof', token),
        apiRequest('/audit/logs?limit=20', token),
        apiRequest('/audit/alerts', token),
        apiRequest('/health'),
        apiRequest('/metrics', token),
        apiRequest('/admin/users', token).catch(() => ({ data: [] })),
      ]);
    setRows(riskRes.data);
    setAdminUsers(Array.isArray(usersRes?.data) ? usersRes.data : []);
    setCacheStatus(riskRes.cacheHeader || '');
    setTasks(taskRes.data);
    setCompliance(compRes.data);
    setAuditVerify(verifyRes.data);
    setAuditProof(proofRes.data);
    setAuditLogs(logsRes.data);
    setAuditAlerts(alertsRes.data);
    setHealth(healthRes.data);
    setMetrics(metricsRes.data);

    const topEmp = riskRes.data?.[0]?._id;
    if (topEmp) {
      const [gRes, hRes] = await Promise.all([
        apiRequest(`/blast-radius/${encodeURIComponent(topEmp)}`, token).catch(() => null),
        apiRequest(`/risk/${encodeURIComponent(topEmp)}/history`, token).catch(() => null),
      ]);
      if (gRes?.data) setSelectedGraph(gRes.data);
      if (hRes?.data) setSelectedHistory(hRes.data);
    }
  }

  useEffect(() => {
    if (!auth || auth.role !== 'admin' || !autoSync) return undefined;
    const timer = setInterval(() => {
      loadAdminData(auth.token, taskStatus).catch(() => {});
    }, 10000);
    return () => clearInterval(timer);
  });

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

  async function handleSendOtp(purpose = 'register') {
    const email = regEmail.trim();
    if (!email) {
      setError('Enter your email address before requesting a verification OTP.');
      return;
    }
    setError('');
    setOtpSending(true);
    try {
      const { data } = await apiRequest('/otp/send', '', {
        method: 'POST',
        body: JSON.stringify({ email, purpose }),
      });
      setOtpPreview(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setOtpSending(false);
    }
  }

  function handleOtpLogin(e) {
    e.preventDefault();
    const email = regEmail.trim();
    const otp = regOtp.trim();
    runAction(async () => {
      const { data } = await apiRequest('/auth/otp/login', '', {
        method: 'POST',
        body: JSON.stringify({ email, otp }),
      });
      setOtpPreview(null);
      setRegOtp('');
      setAuth(data);
    });
  }

  const handleClerkExchange = useCallback(async (clerkToken) => {
    setError('');
    setLoading(true);
    try {
      const { data } = await apiRequest('/auth/clerk/exchange', '', {
        method: 'POST',
        body: JSON.stringify({ token: clerkToken }),
      });
      setAuth(data);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleBindClerkSignOut = useCallback((fn) => {
    clerkSignOutRef.current = fn;
  }, []);

  function handleRegister(e) {
    e.preventDefault();
    const payload = {
      fullName: regFullName.trim(),
      username: loginUser.trim(),
      email: regEmail.trim(),
      password: loginPass,
    };
    if (regOtp.trim()) payload.otp = regOtp.trim();
    runAction(async () => {
      const { data } = await apiRequest('/register', '', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setOtpPreview(null);
      setRegOtp('');
      setLoginPass('');
      setAuth(data);
    });
  }

  function handleLogin(e) {
    e.preventDefault();
    const payload = { username: loginUser.trim(), password: loginPass, portal: portalMode };
    if (mfaChallenge && loginOtp.trim()) payload.otp = loginOtp.trim();
    runAction(async () => {
      try {
        const { data } = await apiRequest('/login', '', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (data.role === 'admin') {
          await loadAdminData(data.token);
          setTab('exposure');
        }
        setMfaChallenge(false);
        setLoginOtp('');
        setLoginPass('');
        setAuth(data);
      } catch (err) {
        if (err.data?.mfaRequired) setMfaChallenge(true);
        throw err;
      }
    });
  }

  async function handleLogout() {
    if (auth?.token) {
      try {
        await apiRequest('/logout', auth.token, { method: 'POST' });
      } catch {
        // clear local session even if token already expired
      }
    }
    if (clerkSignOutRef.current) {
      try {
        await clerkSignOutRef.current();
      } catch {
        // ignore Clerk signOut cleanup errors
      }
    }
    setAuth(null);
    setRows([]);
    setAdminUsers([]);
    setOtpPreview(null);
    setRegOtp('');
    setTasks([]);
    setCompliance(null);
    setAuditVerify(null);
    setAuditProof(null);
    setAuditLogs([]);
    setAuditAlerts(null);
    setMetrics(null);
    setSelectedGraph(null);
    setSimulation(null);
    setCutEdges([]);
    setSelectedHistory(null);
    setDraftResult(null);
    setRagMatches([]);
    setError('');
  }

  const handleInspectGraph = (employeeId) =>
    runAction(async () => {
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(employeeId)}`, auth.token);
      setSelectedGraph(data);
      setSimulation(null);
      setCutEdges([]);
    });

  const runSimulation = async (employeeId, nextCuts) => {
    if (nextCuts.length === 0) {
      setSimulation(null);
      return;
    }
    const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(employeeId)}/simulate`, auth.token, {
      method: 'POST',
      body: JSON.stringify({ cutEdges: nextCuts }),
    });
    setSimulation(data);
  };

  const handleToggleEdgeCut = (edge) =>
    runAction(async () => {
      if (!selectedGraph) return;
      const key = `${edge.from}->${edge.to}`;
      const exists = cutEdges.some((e) => `${e.from}->${e.to}` === key);
      const nextCuts = exists
        ? cutEdges.filter((e) => `${e.from}->${e.to}` !== key)
        : [...cutEdges, { from: edge.from, to: edge.to }];
      setCutEdges(nextCuts);
      await runSimulation(selectedGraph.root, nextCuts);
    });

  const handleSimulateOptimal = () =>
    runAction(async () => {
      if (!selectedGraph) return;
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(selectedGraph.root)}/simulate`, auth.token, {
        method: 'POST',
        body: JSON.stringify({ cutEdges: [] }),
      });
      const best = data.rankedRecommendations?.[0];
      if (!best) return;
      const nextCuts = [{ from: best.from, to: best.to }];
      setCutEdges(nextCuts);
      await runSimulation(selectedGraph.root, nextCuts);
    });

  const handleClearSimulation = () => {
    setCutEdges([]);
    setSimulation(null);
  };

  const handleRevokeEdge = (edge) =>
    runAction(async () => {
      if (!selectedGraph) return;
      await apiRequest('/graph/edges', auth.token, {
        method: 'DELETE',
        body: JSON.stringify({ from: edge.from, to: edge.to }),
      });
      const { data } = await apiRequest(`/blast-radius/${encodeURIComponent(selectedGraph.root)}`, auth.token);
      setSelectedGraph(data);
      setCutEdges([]);
      setSimulation(null);
    });

  const handleInspectHistory = (employeeId) =>
    runAction(async () => {
      const { data } = await apiRequest(`/risk/${encodeURIComponent(employeeId)}/history`, auth.token);
      setSelectedHistory(data);
    });

  const handleAddEdge = (e) => {
    e.preventDefault();
    if (!selectedGraph) return;
    runAction(async () => {
      await apiRequest('/graph/edges', auth.token, {
        method: 'POST',
        body: JSON.stringify({
          from: selectedGraph.root,
          to: edgeTo,
          toType: 'shared_drive',
          relation: 'reads_drive',
          sensitivity: 8,
          recordsExposed: Number(edgeRecords) || 0,
        }),
      });
      const { data } = await apiRequest(
        `/blast-radius/${encodeURIComponent(selectedGraph.root)}`,
        auth.token
      );
      setSelectedGraph(data);
    });
  };

  const handleApprove = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/approve`, auth.token, { method: 'POST' });
      await loadAdminData(auth.token);
    });

  const handleCoApprove = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/co-approve`, auth.token, { method: 'POST' });
      await loadAdminData(auth.token);
    });

  const handleReject = (taskId) =>
    runAction(async () => {
      await apiRequest(`/tasks/${taskId}/reject`, auth.token, {
        method: 'POST',
        body: JSON.stringify({ reason: 'False positive / risk accepted by Security Admin' }),
      });
      await loadAdminData(auth.token);
    });

  const handleStatusFilter = (nextStatus) =>
    runAction(async () => {
      setTaskStatus(nextStatus);
      const { data } = await apiRequest(`/tasks?status=${encodeURIComponent(nextStatus)}`, auth.token);
      setTasks(data);
    });

  const handleDraft = (taskId) =>
    runAction(async () => {
      try {
        const { data } = await apiRequest(`/tasks/${taskId}/draft`, auth.token, { method: 'POST' });
        setDraftResult(data);
      } catch (err) {
        const task = tasks.find((t) => t._id === taskId);
        if (task) {
          const { data: ragData } = await apiRequest('/rag/query', auth.token, {
            method: 'POST',
            body: JSON.stringify({ query: `${task.type} ${task.action}`, topK: 2 }),
          });
          setDraftResult({
            draft: `LLM unavailable (${err.message}). Deterministic action: ${task.action}`,
            citations: ragData.matches,
          });
          return;
        }
        throw err;
      }
    });

  const handleRagSearch = (queryText) =>
    runAction(async () => {
      const q = (queryText ?? ragQuery).trim();
      if (!q) return;
      setRagQuery(q);
      const { data } = await apiRequest('/rag/query', auth.token, {
        method: 'POST',
        body: JSON.stringify({ query: q, topK: 3 }),
      });
      setRagMatches(data.matches);
    });

  if (!auth) {
    return (
      <div className="login-page">
        <img
          src="/assets/login-hero-bg.jpg"
          alt=""
          aria-hidden="true"
          className="login-hero-bg"
        />

        <header className="login-topbar">
          <div className="login-brand-lockup">
            <img src="/assets/logo-b.png" alt="BlastRadius logo" className="login-top-logo" />
            <span className="login-brand-sep" aria-hidden="true" />
            <div>
              <div className="login-top-title">
                BlastRadius <span className="text-orange">KYC</span>
              </div>
              <div className="login-top-sub">Pre-Breach DSPM for Indian Banking</div>
            </div>
          </div>
          <span className="login-live-pill">
            <i className="live-dot" /> Live
          </span>
        </header>

        <main className="login-stage">
          <section className="login-hero-copy" aria-label="Platform highlights">
            <h1 className="login-hero-title">
              Secure Today.
              <br />
              Stay <span className="text-orange">Compliant</span> Tomorrow.
            </h1>
            <p className="login-hero-sub">
              Verify DigiLocker e-KYC &amp; bank IFSC credentials,
              <br />
              map blast radius, and keep customer PII zero-trust protected.
            </p>

            <div className="login-feature-grid">
              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none">
                    <path d="M12 2.5 4.5 5.6v5.7c0 4.9 3.2 9.4 7.5 10.7 4.3-1.3 7.5-5.8 7.5-10.7V5.6L12 2.5Z" fill="#f97316" />
                    <path d="m9.1 12.1 2 2 3.9-4.1" stroke="#fff" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
                <span>Zero-PII<br />KYC Vault</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#f97316" strokeWidth="2">
                    <path d="M6.5 16.5a4 4 0 0 1-.8-7.9A5.5 5.5 0 0 1 16.5 7.5a3.8 3.8 0 0 1 .7 7.5H6.5Z" />
                    <path d="m9.5 12 1.8 1.8 3.5-3.6" stroke="#0f172a" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
                <span>DigiLocker<br />PKCE Verify</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#1e293b" strokeWidth="1.9">
                    <path d="M3 10h18M5 10v7m4-7v7m6-7v7m4-7v7M3 17h18M12 3 3 7h18l-9-4Z" strokeLinecap="round" strokeLinejoin="round" />
                    <circle cx="17.5" cy="17.5" r="3.5" fill="#f97316" stroke="#fff" strokeWidth="1.3" />
                  </svg>
                </div>
                <span>IFSC &amp; Bank<br />Penny-Drop</span>
              </div>

              <div className="login-feature-card">
                <div className="login-feature-icon">
                  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#1e293b" strokeWidth="1.7">
                    <path d="M6 6l6 6m6-6l-6 6m0 0l-6 6m6-6l6 6" />
                    <circle cx="6" cy="6" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="18" cy="6" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="12" cy="12" r="2.4" fill="#fff" stroke="#f97316" strokeWidth="2" />
                    <circle cx="6" cy="18" r="2.6" fill="#f97316" stroke="#ea580c" />
                    <circle cx="18" cy="18" r="2.6" fill="#f97316" stroke="#ea580c" />
                  </svg>
                </div>
                <span>Blast Radius<br />&amp; AI Triage</span>
              </div>
            </div>
          </section>

          <form
            className="login-card-panel"
            onSubmit={
              portalMode === 'customer' && authMode === 'register'
                ? handleRegister
                : portalMode === 'customer' && authMode === 'otp'
                  ? handleOtpLogin
                  : handleLogin
            }
          >
            {clerkEnabled && <ClerkSessionBridge onBindSignOut={handleBindClerkSignOut} />}
            <div className="login-card-head">
              <img src="/assets/logo-b.png" alt="BlastRadius logo" className="login-card-logo" />
              <h1 className="login-card-title">
                BlastRadius <span className="text-orange">KYC</span>
              </h1>
              <p className="login-card-sub">
                {portalMode === 'admin'
                  ? 'Security Officer Console • Privileged Governance Access'
                  : 'Encrypted banking KYC verification & exposure protection'}
              </p>
              {portalMode === 'admin' ? (
                <div className="auth-admin-banner" role="status">
                  <svg viewBox="0 0 20 20" width="14" height="14" fill="currentColor" aria-hidden="true">
                    <path d="M10 2 4 4.5v4.6c0 3.9 2.5 7.4 6 8.5 3.5-1.1 6-4.6 6-8.5V4.5L10 2Z" />
                  </svg>
                  Restricted Admin Portal
                </div>
              ) : (
                <div
                  className="auth-mode-tabs"
                  style={{ gridTemplateColumns: 'repeat(3, 1fr)' }}
                  role="tablist"
                  aria-label="Authentication mode"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={authMode === 'login'}
                    className={authMode === 'login' ? 'active' : ''}
                    onClick={() => {
                      setAuthMode('login');
                      setOtpPreview(null);
                      setError('');
                    }}
                  >
                    Password
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={authMode === 'otp'}
                    className={authMode === 'otp' ? 'active' : ''}
                    onClick={() => {
                      setAuthMode('otp');
                      setMfaChallenge(false);
                      setOtpPreview(null);
                      setError('');
                    }}
                  >
                    Email OTP
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={authMode === 'register'}
                    className={authMode === 'register' ? 'active' : ''}
                    onClick={() => {
                      setAuthMode('register');
                      setMfaChallenge(false);
                      setOtpPreview(null);
                      setError('');
                    }}
                  >
                    Sign Up
                  </button>
                </div>
              )}
              <div className="login-shield-divider" aria-hidden="true">
                <span className="login-divider-line" />
                <span className="login-shield-chip">
                  <svg viewBox="0 0 20 20" width="14" height="14" fill="none">
                    <path d="M10 1.8 3.5 4.4v4.7c0 4 2.7 7.7 6.5 8.9 3.8-1.2 6.5-4.9 6.5-8.9V4.4L10 1.8Z" fill="#f97316" />
                    <path d="m7.6 10 1.6 1.6 3.3-3.4" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <span className="login-divider-line" />
              </div>
            </div>

            {portalMode === 'customer' && (authMode === 'register' || authMode === 'otp') && (
              <>
                {authMode === 'register' && (
                  <div className="login-field">
                    <label htmlFor="reg-fullname" className="login-field-label">
                      Full Legal Name
                    </label>
                    <div className="login-input-wrap">
                      <input
                        id="reg-fullname"
                        name="fullName"
                        value={regFullName}
                        onChange={(e) => setRegFullName(e.target.value)}
                        placeholder="e.g. Aarav Sharma"
                        autoComplete="name"
                        style={{ paddingLeft: 14 }}
                        required
                      />
                    </div>
                  </div>
                )}

                <div className="login-field">
                  <label htmlFor="reg-email" className="login-field-label">
                    Email Address
                    <span className="otp-channel-pill">
                      {OTP_CHANNEL_LABELS[otpChannelHint] || otpChannelHint}
                    </span>
                  </label>
                  <div className="otp-inline-row">
                    <input
                      id="reg-email"
                      name="email"
                      type="email"
                      value={regEmail}
                      onChange={(e) => setRegEmail(e.target.value)}
                      placeholder="name@example.com"
                      autoComplete="email"
                      required
                    />
                    <button
                      type="button"
                      className="otp-send-btn"
                      onClick={() => handleSendOtp(authMode === 'otp' ? 'login' : 'register')}
                      disabled={otpSending}
                    >
                      {otpSending ? 'Sending...' : 'Send Email OTP'}
                    </button>
                  </div>
                  {(otpPreview || authMode === 'otp') && (
                    <div className="otp-preview-box">
                      <span>
                        {otpPreview ? (
                          <>
                            Sent via <b>{OTP_CHANNEL_LABELS[otpPreview.channel] || otpPreview.channel}</b> (valid{' '}
                            {Math.round((otpPreview.expiresInSec || 300) / 60)}m)
                            {otpPreview.previewOtp && (
                              <> &bull; Sandbox OTP: <code>{otpPreview.previewOtp}</code></>
                            )}
                          </>
                        ) : (
                          'Click "Send Email OTP" to receive a 6-digit login code in your email.'
                        )}
                      </span>
                      <input
                        aria-label="Email verification OTP"
                        value={regOtp}
                        onChange={(e) => setRegOtp(e.target.value)}
                        placeholder="Enter 6-digit Email OTP"
                        inputMode="numeric"
                        maxLength={6}
                        required={authMode === 'otp'}
                      />
                    </div>
                  )}
                </div>
              </>
            )}

            {(portalMode === 'admin' || authMode !== 'otp') && (
              <>
                <div className="login-field">
                  <label htmlFor="login-username" className="login-field-label">
                    <svg viewBox="0 0 20 20" width="15" height="15" fill="#1e293b" aria-hidden="true">
                      <path d="M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 7a6 6 0 1 1 12 0H4Z" />
                    </svg>
                    Username
                  </label>
                  <div className="login-input-wrap">
                    <svg viewBox="0 0 20 20" width="16" height="16" fill="#64748b" className="login-input-icon" aria-hidden="true">
                      <path d="M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 7a6 6 0 1 1 12 0H4Z" />
                    </svg>
                    <input
                      id="login-username"
                      name="username"
                      value={loginUser}
                      onChange={(e) => setLoginUser(e.target.value)}
                      placeholder="Enter username"
                      autoComplete="username"
                      required
                    />
                  </div>
                </div>

                <div className="login-field">
                  <label htmlFor="login-password" className="login-field-label">
                    <svg viewBox="0 0 20 20" width="15" height="15" fill="#1e293b" aria-hidden="true">
                      <path d="M6 8V6a4 4 0 1 1 8 0v2h1a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 15 18H5a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 5 8h1Zm2 0h4V6a2 2 0 1 0-4 0v2Z" />
                    </svg>
                    Password
                  </label>
                  <div className="login-input-wrap">
                    <svg viewBox="0 0 20 20" width="16" height="16" fill="#64748b" className="login-input-icon" aria-hidden="true">
                      <path d="M6 8V6a4 4 0 1 1 8 0v2h1a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 15 18H5a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 5 8h1Zm2 0h4V6a2 2 0 1 0-4 0v2Z" />
                    </svg>
                    <input
                      id="login-password"
                      name="password"
                      type={showPass ? 'text' : 'password'}
                      value={loginPass}
                      onChange={(e) => setLoginPass(e.target.value)}
                      placeholder="Enter password"
                      autoComplete="current-password"
                      required
                    />
                    <button
                      type="button"
                      className="login-eye-btn"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label={showPass ? 'Hide password' : 'Show password'}
                      title={showPass ? 'Hide password' : 'Show password'}
                    >
                      {showPass ? (
                        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12Z" />
                          <circle cx="12" cy="12" r="2.8" />
                        </svg>
                      ) : (
                        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M3 3l18 18" />
                          <path d="M10.6 5.2A10.7 10.7 0 0 1 12 5c6.5 0 10 7 10 7a16.8 16.8 0 0 1-3.2 4.3M6.7 6.7C4.1 8.5 2 12 2 12s3.5 7 10 7c1.8 0 3.4-.4 4.8-1.1" />
                          <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
                        </svg>
                      )}
                    </button>
                  </div>
                </div>
              </>
            )}

            {mfaChallenge && (
              <div className="login-field">
                <label htmlFor="login-otp" className="login-field-label">
                  6-digit MFA OTP
                </label>
                <div className="login-input-wrap">
                  <input
                    id="login-otp"
                    name="otp"
                    value={loginOtp}
                    onChange={(e) => setLoginOtp(e.target.value)}
                    placeholder="Enter 6-digit OTP"
                    inputMode="numeric"
                    maxLength={6}
                    style={{ paddingLeft: 14 }}
                    required
                  />
                </div>
              </div>
            )}

            <button type="submit" className="login-submit-btn" disabled={loading}>
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" />
                <polyline points="10 17 15 12 10 7" />
                <line x1="15" y1="12" x2="3" y2="12" />
              </svg>
              {loading
                ? portalMode === 'customer' && authMode === 'register'
                  ? 'Creating Account...'
                  : 'Signing in...'
                : portalMode === 'admin'
                  ? 'Sign in to Admin Console'
                  : authMode === 'register'
                    ? 'Create Customer Account'
                    : authMode === 'otp'
                      ? 'Verify OTP & Sign In'
                      : 'Sign in to KYC Portal'}
            </button>

            {portalMode === 'customer' && clerkEnabled && (
              <ClerkAuthBox
                onExchange={handleClerkExchange}
                onError={setError}
                disabled={loading}
              />
            )}

            <div className="login-security-note">
              <span className="login-security-caption">
                {portalMode === 'admin'
                  ? 'Admin accounts are provisioned strictly by the operator via CLI/DB — public admin signup is disabled.'
                  : 'New accounts are registered strictly as verified Customers with AES-256-GCM KYC isolation.'}
              </span>
              <button
                type="button"
                className="admin-switch-btn"
                onClick={() => {
                  const nextPortal = portalMode === 'admin' ? 'customer' : 'admin';
                  setPortalMode(nextPortal);
                  setAuthMode('login');
                  setMfaChallenge(false);
                  setLoginOtp('');
                  setLoginUser('');
                  setLoginPass('');
                  setError('');
                }}
              >
                {portalMode === 'admin'
                  ? '← Return to Customer Sign In & Signup'
                  : 'Security Officer? Open Admin Portal →'}
              </button>
            </div>

            {digiNotice && portalMode === 'customer' && (
              <div className="digi-redirect-banner" role="status">
                <span>{digiNotice}</span>
                <button
                  type="button"
                  className="digi-redirect-close"
                  aria-label="Dismiss DigiLocker notice"
                  onClick={() => setDigiNotice('')}
                >
                  ×
                </button>
              </div>
            )}

            {error && <p className="error" role="alert">{error}</p>}

            <div className="login-card-footer">
              <span className="login-divider-line" />
              <span>DETECT &bull; ANALYZE &bull; MITIGATE</span>
              <span className="login-divider-line" />
            </div>
          </form>
        </main>

        <footer className="login-bottom-badge">
          <svg viewBox="0 0 22 22" width="19" height="19" fill="none" aria-hidden="true">
            <path d="M11 2 4 4.8v5.1c0 4.3 2.9 8.2 7 9.5 4.1-1.3 7-5.2 7-9.5V4.8L11 2Z" fill="#fff" />
            <path d="m8.2 10.9 2 2 3.8-4" stroke="#f97316" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>
            Banking-Grade Security <span className="login-footer-sep">|</span> Powered by Advanced DSPM &amp; RAG
          </span>
        </footer>
      </div>
    );
  }

  if (auth.role === 'user' || auth.role === 'scanner') {
    return (
      <>
        {clerkEnabled && <ClerkSessionBridge onBindSignOut={handleBindClerkSignOut} />}
        <UserPortal
          auth={auth}
          onLogout={handleLogout}
          onMfaEnabled={() => setAuth((prev) => ({ ...prev, mfaEnabled: true }))}
          onProfileUpdated={(profile) =>
            setAuth((prev) => ({
              ...prev,
              fullName: profile?.fullName || prev.fullName,
            }))
          }
        />
      </>
    );
  }

  return (
    <>
      {clerkEnabled && <ClerkSessionBridge onBindSignOut={handleBindClerkSignOut} />}
      <AdminConsole
      auth={auth}
      rows={rows}
      adminUsers={adminUsers}
      autoSync={autoSync}
      onToggleAutoSync={() => setAutoSync((v) => !v)}
      tasks={tasks}
      taskStatus={taskStatus}
      compliance={compliance}
      auditVerify={auditVerify}
      auditProof={auditProof}
      auditLogs={auditLogs}
      auditAlerts={auditAlerts}
      health={health}
      metrics={metrics}
      cacheStatus={cacheStatus}
      selectedGraph={selectedGraph}
      simulation={simulation}
      cutEdges={cutEdges}
      selectedHistory={selectedHistory}
      draftResult={draftResult}
      ragQuery={ragQuery}
      setRagQuery={setRagQuery}
      ragMatches={ragMatches}
      edgeTo={edgeTo}
      setEdgeTo={setEdgeTo}
      edgeRecords={edgeRecords}
      setEdgeRecords={setEdgeRecords}
      tab={tab}
      setTab={setTab}
      search={search}
      setSearch={setSearch}
      loading={loading}
      error={error}
      onLogout={handleLogout}
      onRefresh={() => runAction(() => loadAdminData(auth.token))}
      onInspectGraph={handleInspectGraph}
      onInspectHistory={handleInspectHistory}
      onToggleEdgeCut={handleToggleEdgeCut}
      onSimulateOptimal={handleSimulateOptimal}
      onClearSimulation={handleClearSimulation}
      onRevokeEdge={handleRevokeEdge}
      onAddEdge={handleAddEdge}
      onStatusFilter={handleStatusFilter}
      onApprove={handleApprove}
      onCoApprove={handleCoApprove}
      onReject={handleReject}
      onDraft={handleDraft}
      onRagSearch={handleRagSearch}
      onMfaEnabled={() => setAuth((prev) => ({ ...prev, mfaEnabled: true }))}
    />
    </>
  );
}
