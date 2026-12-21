import React from 'react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  scope?: 'app' | 'route';
  routeLabel?: string;
  onReturnToDashboard?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(): void {
    // Intentionally suppress console stack/data dumps to avoid exposing tokens or internal state.
  }

  private handleReset = () => {
    this.setState({ hasError: false });
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const isAppScope = this.props.scope === 'app';

    return (
      <div
        role="alert"
        className={`flex items-center justify-center p-6 ${
          isAppScope ? 'min-h-screen bg-surface-container-lowest' : 'min-h-[420px]'
        }`}
      >
        <div className="w-full max-w-md rounded-xl bg-surface-card border border-severity-critical/40 p-6 flex flex-col gap-4 shadow-xl">
          <div className="flex items-start gap-3">
            <span
              className="material-symbols-outlined text-[24px] text-severity-critical shrink-0"
              aria-hidden="true"
            >
              error_outline
            </span>
            <div className="flex flex-col gap-1">
              <h2 className="text-[16px] font-semibold text-text-primary">
                {isAppScope
                  ? 'Something went wrong displaying TrailGuard'
                  : `Unable to render ${this.props.routeLabel ?? 'this section'}`}
              </h2>
              <p className="text-[13px] text-text-secondary leading-relaxed">
                An unexpected interface error occurred while displaying the current view. Your
                backend data and session remain unchanged.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            {this.props.onReturnToDashboard && (
              <button
                type="button"
                onClick={() => {
                  this.setState({ hasError: false });
                  this.props.onReturnToDashboard?.();
                }}
                className="px-3.5 py-2 rounded-lg bg-surface-container text-text-primary hover:bg-surface-hover text-[13px] font-medium transition-colors"
              >
                Back to Dashboard
              </button>
            )}
            <button
              type="button"
              onClick={
                isAppScope ? () => window.location.reload() : this.handleReset
              }
              className="px-4 py-2 rounded-lg bg-primary text-on-primary hover:bg-secondary text-[13px] font-semibold transition-colors"
            >
              {isAppScope ? 'Reload application' : 'Try again'}
            </button>
          </div>
        </div>
      </div>
    );
  }
}
