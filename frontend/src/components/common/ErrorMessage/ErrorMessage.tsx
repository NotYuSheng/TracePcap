import { Button } from '@/components/ui/button';
import { Alert } from '@components/common/Alert';
import './ErrorMessage.css';
import { RotateCwIcon, TriangleAlertIcon } from 'lucide-react';

interface ErrorMessageProps {
  title?: string;
  message: string;
  onRetry?: () => void;
}

export const ErrorMessage = ({ title = 'Error', message, onRetry }: ErrorMessageProps) => {
  return (
    <div className="error-message-container">
      <Alert variant="danger" role="alert">
        <div className="error-icon text-[2rem] text-(--tracepcap-danger)">
          <TriangleAlertIcon aria-hidden="true" />
        </div>
        <div className="error-content">
          <h5 className="error-title text-[1.1rem] font-semibold mb-2 text-[#842029] dark:text-[#f8d7da]">
            {title}
          </h5>
          <p className="error-text mb-4 text-[#58151c] dark:text-[#f1aeb5]">{message}</p>
          {onRetry && (
            <Button variant="outline" size="sm" onClick={onRetry} className="text-destructive">
              <RotateCwIcon aria-hidden="true" /> Retry
            </Button>
          )}
        </div>
      </Alert>
    </div>
  );
};
