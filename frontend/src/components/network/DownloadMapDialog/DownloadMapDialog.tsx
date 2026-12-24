import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';

/**
 * The network map's draw.io export uses whatever labels, filters and groups are set right now,
 * and nothing on screen says so: this asks before saving, so they can be checked first (#1632).
 * A reminder only: the settings are changed in their own panels.
 */
export function DownloadMapDialog({
  open,
  onDownload,
  onCancel,
}: {
  open: boolean;
  onDownload: () => void;
  onCancel: () => void;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={next => {
        if (!next) onCancel();
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Download network map?</DialogTitle>
          <DialogDescription>
            The diagram is exported with your current settings. Before you download, check:
          </DialogDescription>
        </DialogHeader>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          <li>
            <strong>Node labels</strong>: which details appear under each device
          </li>
          <li>
            <strong>Filters and number of hosts</strong>: hidden hosts are left out
          </li>
          <li>
            <strong>Groups</strong>: names and notes
          </li>
        </ul>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>
            Cancel
          </Button>
          <Button
            onClick={() => {
              onDownload();
              onCancel();
            }}
          >
            Download
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
