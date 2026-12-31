import { useEffect, useState } from 'react';
import { ClerkProvider } from '@clerk/clerk-react';
import { apiUrl } from '../api';
import App from '../App.jsx';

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
          clerkKey: envKey || cfg?.clerkPublishableKey || '',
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
      <div className="login-page" style={{ display: 'grid', placeItems: 'center', color: '#fff' }}>
        Loading BlastRadius KYC...
      </div>
    );
  }

  if (state.clerkKey) {
    return (
      <ClerkProvider publishableKey={state.clerkKey} afterSignOutUrl="/">
        <App clerkEnabled otpChannelHint={state.otpChannel} />
      </ClerkProvider>
    );
  }

  return <App clerkEnabled={false} otpChannelHint={state.otpChannel} />;
}
