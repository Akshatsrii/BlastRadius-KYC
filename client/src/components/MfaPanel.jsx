import { useState } from 'react';
import { apiRequest } from '../api';

export default function MfaPanel({ token, initialEnabled, onEnabled, onPasswordRotated }) {
  const [setupData, setSetupData] = useState(null);
  const [otp, setOtp] = useState('');
  const [status, setStatus] = useState(initialEnabled ? 'enabled' : 'disabled');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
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

  async function handleRotatePassword(e) {
    e.preventDefault();
    setMsg('');
    setLoading(true);
    try {
      await apiRequest('/password/change', token, {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setMsg('Password rotated & active JWT sessions revoked. Please sign in again.');
      if (onPasswordRotated) onPasswordRotated();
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
          <h3>Banking MFA (RFC-6238 TOTP) &amp; Credential Rotation</h3>
          <p className="subtitle">
            Encrypts TOTP secret with HKDF-SHA256 + AES-256-GCM (v2) and revokes old JWTs immediately upon password rotation.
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
          <button type="submit" disabled={loading}>Verify &amp; Enable</button>
        </form>
      )}

      <form className="edge-form" onSubmit={handleRotatePassword}>
        <span>Rotate Admin Password:</span>
        <input
          type="password"
          value={currentPassword}
          onChange={(e) => setCurrentPassword(e.target.value)}
          placeholder="Current password"
          required
        />
        <input
          type="password"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          placeholder="New password (>=12 chars + symbol)"
          minLength={12}
          required
        />
        <button type="submit" className="secondary" disabled={loading}>
          Rotate &amp; Revoke Sessions
        </button>
      </form>

      {msg && <p className="muted">{msg}</p>}
    </div>
  );
}
