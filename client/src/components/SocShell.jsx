import { useState } from 'react';

/**
 * Shared SOC shell (header wave, dark sidebar, architectural backdrop).
 * Used by Customer KYC Portal so visual branding stays unified across all screens.
 */
export default function SocShell({ auth, navItems, activeNav, onLogout, liveLabel = 'Live', children }) {
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="soc-shell">
      <img
        src="/assets/header-wave.jpg"
        alt=""
        aria-hidden="true"
        className="soc-header-wave-bg"
      />

      <header className="soc-topbar">
        <div className="soc-brand">
          <img src="/assets/logo-b.png" alt="BlastRadius logo" className="soc-logo-img" />
          <div className="soc-brand-divider" />
          <div>
            <div className="soc-brand-name">
              <span>BlastRadius</span> <span className="text-orange">KYC</span>
            </div>
            <div className="soc-brand-sub">Pre-Breach DSPM for Indian Banking</div>
          </div>
        </div>

        <div className="soc-top-right">
          <span className="soc-live-pill">
            <i className="soc-live-dot" /> {liveLabel}
          </span>
          <span className="soc-top-sep" />
          <div className="soc-user-chip">
            <span className="soc-avatar">{(auth.fullName || auth.username || 'U')[0].toUpperCase()}</span>
            <span className="adm-user-meta">
              <strong className="soc-username">{auth.fullName || auth.username}</strong>
              <small>@{auth.username}</small>
            </span>
            <button
              type="button"
              className="soc-chev-btn"
              onClick={() => setMenuOpen((o) => !o)}
              aria-label="Account menu"
              aria-expanded={menuOpen}
            >
              ▾
            </button>
            {menuOpen && (
              <div className="soc-user-menu">
                <button
                  type="button"
                  className="soc-logout-link"
                  onClick={() => {
                    setMenuOpen(false);
                    onLogout();
                  }}
                >
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="soc-body">
        <aside className="soc-sidebar" aria-label="Console navigation">
          <nav className="soc-nav">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`soc-nav-item ${activeNav === item.id ? 'active' : ''}`}
                onClick={item.onClick}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            ))}
          </nav>

          <div className="soc-zero-pii-card">
            <div className="soc-zero-shield" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="26" height="26" fill="none">
                <path
                  d="M12 2.5 4.5 5.6v5.7c0 4.9 3.2 9.4 7.5 10.7 4.3-1.3 7.5-5.8 7.5-10.7V5.6L12 2.5Z"
                  fill="#f97316"
                />
                <path
                  d="m8.8 12.1 2.2 2.2 4.2-4.3"
                  stroke="#fff"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </div>
            <div>Zero-PII</div>
            <div>by Design</div>
          </div>

          <img
            src="/assets/sidebar-wave.jpg"
            alt=""
            aria-hidden="true"
            className="soc-sidebar-wave-img"
          />
        </aside>

        <main className="soc-main">
          <img
            src="/assets/bob-building.jpg"
            alt=""
            aria-hidden="true"
            className="soc-main-building-bg"
          />
          {children}
        </main>
      </div>
    </div>
  );
}
