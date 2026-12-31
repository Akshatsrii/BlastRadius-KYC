import { useEffect, useState } from 'react';
import { ClerkProvider } from '@clerk/clerk-react';
import { apiUrl } from '../api';
import App from '../App.jsx';
import ErrorBoundary from './ErrorBoundary.jsx';

export default function RootBootstrap() {
  const envKey = import.meta.env.VITE_CLERK_PUBLISHABLE_KEY || '';
  const [state, setState] = useState({
    ready: Boolean(envKey),
    clerkKey: envKey,
    otpChannel: 'demo-sandbox',
  });

  useEffect(() => {
    let active = true;
    fetch(apiUrl('/auth/config'))
      .then((res) => (res.ok ? res.json() : null))
      .then((cfg) => {
        if (!active) return;
        setState({
          ready: true,
          clerkKey: cfg ? (cfg.clerkEnabled ? cfg.clerkPublishableKey || envKey : '') : envKey,
          otpChannel: cfg?.otpChannel || 'demo-sandbox',
        });
      })
      .catch(() => {
        if (!active) return;
        setState((prev) => ({ ...prev, ready: true }));
      });
    return () => {
      active = false;
    };
  }, [envKey]);

  if (!state.ready) {
    return (
      <div className="login-page" style={{ display: 'grid', placeItems: 'center', padding: 24 }}>
        <div className="boot-loader-card" role="status" aria-live="polite">
          <div className="boot-spinner" aria-hidden="true" />
          <strong>Initializing BlastRadius KYC</strong>
          <span>Checking Redis, OTP delivery &amp; SSO configuration...</span>
        </div>
      </div>
    );
  }

  return (
    <ErrorBoundary>
      {state.clerkKey ? (
        <ClerkProvider publishableKey={state.clerkKey} afterSignOutUrl="/">
          <App clerkEnabled otpChannelHint={state.otpChannel} />
        </ClerkProvider>
      ) : (
        <App clerkEnabled={false} otpChannelHint={state.otpChannel} />
      )}
    </ErrorBoundary>
  );
}
