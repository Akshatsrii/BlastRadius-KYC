import { useEffect, useRef } from 'react';
import { SignInButton, SignUpButton, useAuth, useClerk } from '@clerk/clerk-react';

/**
 * Headless Clerk session bridge kept mounted while Clerk is enabled so logout
 * revokes both the internal BlastRadius JWT and the active Clerk session.
 */
export function ClerkSessionBridge({ onBindSignOut }) {
  const { signOut } = useClerk();
  useEffect(() => {
    onBindSignOut(() => signOut());
    return () => onBindSignOut(null);
  }, [signOut, onBindSignOut]);
  return null;
}

/**
 * Renders Google OAuth + Email verification buttons via Clerk's hosted modal
 * and exchanges the Clerk session JWT for BlastRadius's internal customer JWT.
 */
export default function ClerkAuthBox({ onExchange, onError, disabled }) {
  const { isSignedIn, getToken } = useAuth();
  const { signOut } = useClerk();
  const exchangedRef = useRef(false);

  useEffect(() => {
    let active = true;
    if (!isSignedIn) {
      exchangedRef.current = false;
      return undefined;
    }
    if (exchangedRef.current) return undefined;
    exchangedRef.current = true;

    (async () => {
      try {
        const clerkToken = await getToken();
        if (active && clerkToken) {
          await onExchange(clerkToken);
        }
      } catch (err) {
        exchangedRef.current = false;
        await signOut().catch(() => {});
        if (active) onError?.(err.message || 'Clerk authentication exchange failed');
      }
    })();

    return () => {
      active = false;
    };
  }, [isSignedIn, getToken, signOut, onExchange, onError]);

  return (
    <div className="clerk-auth-box">
      <div className="clerk-divider">
        <span className="login-divider-line" />
        <span>OR CONTINUE INSTANTLY</span>
        <span className="login-divider-line" />
      </div>
      <div className="clerk-btn-row">
        <SignInButton mode="modal">
          <button type="button" className="clerk-oauth-btn" disabled={disabled}>
            <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
              <path fill="#EA4335" d="M12 10.2v3.9h5.4c-.2 1.4-1.6 4.1-5.4 4.1-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.7 3.6 14.6 2.7 12 2.7 6.9 2.7 2.7 6.9 2.7 12s4.2 9.3 9.3 9.3c5.4 0 8.9-3.8 8.9-9.1 0-.6-.1-1.1-.2-1.6H12Z" />
            </svg>
            Google / Email Sign In
          </button>
        </SignInButton>
        <SignUpButton mode="modal">
          <button type="button" className="clerk-oauth-btn secondary" disabled={disabled}>
            Clerk Signup
          </button>
        </SignUpButton>
      </div>
    </div>
  );
}
