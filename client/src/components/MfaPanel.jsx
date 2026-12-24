import { useState } from 'react';
import { apiRequest } from '../api';

export default function MfaPanel({ token, initialEnabled, onEnabled }) {
  const [setupData, setSetupData] = useState(null);
  const [otp, setOtp] = useState('');
  const [status, setStatus] = useState(initialEnabled ? 'enabled' : 'disabled');
  const [msg, setMsg] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSetup() {
    setMsg('');
    setLoading(true);
    try {
      const { data } = await apiRequest('/mfa/setup', token, { method: 'POST' });
      setSetupData(data);
    } catch (err) {
      setMsg(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleVerify(e) {
    e.preventDefault();
    setMsg('');
    setLoading(true);
    try {
      await apiRequest('/mfa/verify', token, {
        method: 'POST',
        body: JSON.stringify({ otp }),
      });
      setStatus('enabled');
      setSetupData(null);
      setOtp('');
      setMsg('TOTP 2FA enabled for your account.');
      if (onEnabled) onEnabled();
    } catch (err) {
      setMsg(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="blast-card">
      <div className="blast-summary">
        <div>
          <h3>Banking MFA (RFC-6238 TOTP)</h3>
          <p className="subtitle">
            Encrypts TOTP secret at rest using AES-256-GCM; required on future logins once enabled.
          </p>
        </div>
        <div className="blast-kpis">
          <span className={`pill ${status === 'enabled' ? '' : 'warn'}`}>
            Status: <b>{status === 'enabled' ? 'ENABLED' : 'DISABLED'}</b>
          </span>
          {status !== 'enabled' && !setupData && (
            <button type="button" onClick={handleSetup} disabled={loading}>
              Setup TOTP 2FA
            </button>
          )}
        </div>
      </div>

      {setupData && (
        <form className="edge-form" onSubmit={handleVerify}>
          <span>
            Secret: <code>{setupData.secret}</code>
          </span>
          <input
            value={otp}
            onChange={(e) => setOtp(e.target.value)}
            placeholder="Enter 6-digit OTP"
            maxLength={6}
            required
          />
          <button type="submit" disabled={loading}>Verify & Enable</button>
        </form>
      )}

      {msg && <p className="muted">{msg}</p>}
    </div>
  );
}
