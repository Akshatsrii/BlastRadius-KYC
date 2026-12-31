import { Component } from 'react';

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      message: error?.message || 'Unexpected rendering error occurred.',
    };
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="login-page" style={{ display: 'grid', placeItems: 'center', padding: 24 }}>
        <div className="error-boundary-card" role="alert">
          <img src="/assets/logo-b.png" alt="BlastRadius logo" className="login-card-logo" />
          <h1>BlastRadius KYC Console Interrupted</h1>
          <p>{this.state.message}</p>
          <button
            type="button"
            className="soc-btn-orange"
            onClick={() => window.location.reload()}
          >
            Reload Console
          </button>
        </div>
      </div>
    );
  }
}
