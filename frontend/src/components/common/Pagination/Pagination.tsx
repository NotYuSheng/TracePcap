import React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { cn } from '@/lib/utils';
import { pageWindow } from './pageWindow';

interface PaginationProps {
  currentPage: number;
  totalPages: number;
  totalItems?: number;
  pageSize?: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  showPageSizeSelector?: boolean;
  /**
   * Compact mode for narrow containers (e.g. the monitor drift panels, where the pager sits in a
   * ~250px column): icon-only Previous/Next and fewer page numbers, so it fits on one row.
   */
  compact?: boolean;
}

export const Pagination: React.FC<PaginationProps> = ({
  currentPage,
  totalPages,
  totalItems = 0,
  pageSize = 25,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50, 100],
  showPageSizeSelector = true,
  compact = false,
}) => {
  if (totalPages === 0) return null;

  const startItem = totalItems === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const endItem = Math.min(currentPage * pageSize, totalItems);
  const go = (p: number) => onPageChange(Math.min(totalPages, Math.max(1, p)));

  return (
    <div
      className={cn(
        'pagination-container flex flex-wrap items-center justify-between gap-4 px-4 py-3',
        compact && 'pagination-container--compact gap-2 px-2 py-2'
      )}
    >
      <div className="flex flex-wrap items-center gap-6">
        <span className="text-sm text-muted-foreground">
          Showing {startItem} to {endItem} of {totalItems} items
        </span>

        {showPageSizeSelector && onPageSizeChange && (
          <div className="flex items-center gap-2">
            <Label
              htmlFor="pageSize"
              className="text-sm font-normal whitespace-nowrap text-muted-foreground"
            >
              Items per page:
            </Label>
            <NativeSelect
              id="pageSize"
              size="sm"
              value={pageSize}
              onChange={e => onPageSizeChange(parseInt(e.target.value, 10))}
            >
              {pageSizeOptions.map(size => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </NativeSelect>
          </div>
        )}
      </div>

      <nav aria-label="Page navigation" className="flex flex-wrap items-center gap-1">
        <Button
          variant="ghost"
          size={compact ? 'icon-sm' : 'sm'}
          onClick={() => go(currentPage - 1)}
          disabled={currentPage <= 1}
          aria-label="Previous page"
        >
          <ChevronLeft aria-hidden="true" />
          {!compact && <span className="max-sm:hidden">Previous</span>}
        </Button>
        {pageWindow(currentPage, totalPages, compact ? 3 : 5).map((p, i) =>
          p === 'gap' ? (
            <span key={`gap${i}`} className="px-1 text-muted-foreground" aria-hidden="true">
              …
            </span>
          ) : (
            <Button
              key={p}
              variant={p === currentPage ? 'outline' : 'ghost'}
              size="icon-sm"
              aria-current={p === currentPage ? 'page' : undefined}
              onClick={() => go(p)}
            >
              {p}
            </Button>
          )
        )}
        <Button
          variant="ghost"
          size={compact ? 'icon-sm' : 'sm'}
          onClick={() => go(currentPage + 1)}
          disabled={currentPage >= totalPages}
          aria-label="Next page"
        >
          {!compact && <span className="max-sm:hidden">Next</span>}
          <ChevronRight aria-hidden="true" />
        </Button>
      </nav>
    </div>
  );
};
