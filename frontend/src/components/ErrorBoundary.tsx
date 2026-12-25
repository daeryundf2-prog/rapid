import { Component, type ReactNode } from "react";
import { LiveRegion } from "../a11y";
import { ErrorState } from "../features/views/ViewState";

export interface ErrorBoundaryProps {
  label?: string;
  resetKey?: unknown;
  outermost?: boolean;
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

function errorMessage(label: string, error: Error): string {
  const detail = error.message.trim();
  return detail ? `${label} 표시 중 오류가 발생했습니다. ${detail}` : `${label} 표시 중 오류가 발생했습니다.`;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  private readonly reset = (): void => {
    this.setState({ error: null });
  };

  render(): ReactNode {
    if (!this.state.error) return this.props.children;
    const label = this.props.label ?? "화면";
    return (
      <div className="error-boundary">
        {this.props.outermost ? <LiveRegion /> : null}
        <ErrorState message={errorMessage(label, this.state.error)} onRetry={this.reset} />
      </div>
    );
  }
}
