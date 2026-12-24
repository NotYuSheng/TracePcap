import { useEffect, useState } from 'react';
import { SideDrawer } from '@components/common/SideDrawer';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Check } from '@components/common/Check';
import { useStore } from '@/store';
import {
  NODE_LABEL_FIELD_META,
  type NodeLabelConfig,
  type NodeLabelFieldOption,
} from '@/store/slices/nodeLabelSlice';
import { ArrowDownIcon, ArrowUpIcon, CirclePlusIcon, MonitorIcon, XIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface NodeLabelSettingsModalProps {
  show: boolean;
  onHide: () => void;
  /** Render target so the modal stays inside the (possibly fullscreen) graph card. */
  container?: HTMLElement;
}

/** Example values used to render a live preview of the chosen label layout. */
const PREVIEW_VALUES: Record<string, string> = {
  roleLabel: 'Finance DB',
  ip: '192.168.1.42',
  hostname: 'Johns-MacBook.local',
  loggedInUser: 'jsmith',
  mac: 'a4:83:e7:1a:2b:3c',
  deviceType: 'Laptop / Desktop',
  manufacturer: 'Apple',
};

/**
 * Lets the analyst choose which host attributes (and optional custom text) are drawn
 * as lines of text beneath each node in the network topology graph.
 */
export const NodeLabelSettingsModal = ({
  show,
  onHide,
  container,
}: NodeLabelSettingsModalProps) => {
  const config = useStore(s => s.nodeLabelConfig);
  const setNodeLabelConfig = useStore(s => s.setNodeLabelConfig);
  const resetNodeLabelConfig = useStore(s => s.resetNodeLabelConfig);

  // Draft state so changes only apply on Save.
  const [fields, setFields] = useState<NodeLabelFieldOption[]>(config.fields);
  const [customText, setCustomText] = useState<string[]>(config.customText);

  // Re-seed the draft from the live config each time the modal opens.
  useEffect(() => {
    if (show) {
      setFields(config.fields);
      setCustomText(config.customText);
    }
  }, [show, config]);

  const setCustomLine = (index: number, value: string) =>
    setCustomText(prev => prev.map((t, i) => (i === index ? value : t)));
  const addCustomLine = () => setCustomText(prev => [...prev, '']);
  const removeCustomLine = (index: number) =>
    setCustomText(prev => prev.filter((_, i) => i !== index));

  const toggleField = (index: number) =>
    setFields(prev => prev.map((f, i) => (i === index ? { ...f, enabled: !f.enabled } : f)));

  const moveField = (index: number, dir: -1 | 1) =>
    setFields(prev => {
      const target = index + dir;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });

  const handleSave = () => {
    // Drop blank lines on save so empty rows don't render as gaps under nodes.
    // Keep the rest of the config: the map's edge route is stored with the labels (#1633).
    const newConfig: NodeLabelConfig = {
      ...config,
      fields,
      customText: customText.filter(t => t.trim()),
    };
    setNodeLabelConfig(newConfig);
    onHide();
  };

  const handleReset = () => {
    resetNodeLabelConfig();
    onHide();
  };

  const previewLines = [
    ...fields.filter(f => f.enabled).map(f => PREVIEW_VALUES[f.field]),
    ...customText.map(t => t.trim()).filter(Boolean),
  ];

  return (
    <SideDrawer
      show={show}
      onHide={onHide}
      title="Customize node labels"
      titleId="node-labels-title"
      container={container}
      footer={
        <>
          <Button variant="outline" className="mr-auto" onClick={handleReset}>
            Reset to default
          </Button>
          <Button variant="secondary" onClick={onHide}>
            Cancel
          </Button>
          <Button onClick={handleSave}>Apply</Button>
        </>
      }
    >
      <p className="text-muted-foreground text-sm mb-4">
        Choose which details appear as text beneath each node, and the order they stack in. Fields
        with no value for a given host are skipped automatically.
      </p>

      <div className="flex flex-col gap-1 mb-4">
        {fields.map((f, i) => (
          <div key={f.field} className="flex items-center gap-2 border rounded px-2 py-1">
            <Check
              type="checkbox"
              id={`node-label-${f.field}`}
              checked={f.enabled}
              onChange={() => toggleField(i)}
            />
            <Icon
              name={NODE_LABEL_FIELD_META[f.field].icon}
              className="text-muted-foreground"
              aria-hidden="true"
            />
            <span className="grow">{NODE_LABEL_FIELD_META[f.field].label}</span>
            <Button
              variant="outline"
              size="sm"
              className="py-0 px-1"
              title="Move up"
              disabled={i === 0}
              onClick={() => moveField(i, -1)}
            >
              <ArrowUpIcon aria-hidden="true" />
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="py-0 px-1"
              title="Move down"
              disabled={i === fields.length - 1}
              onClick={() => moveField(i, 1)}
            >
              <ArrowDownIcon aria-hidden="true" />
            </Button>
          </div>
        ))}
      </div>

      <div className="mb-4">
        <Label className="text-sm font-semibold mb-1">Custom text (optional)</Label>
        <div className="flex flex-col gap-1">
          {customText.map((line, i) => (
            <div key={i} className="flex items-center gap-2">
              <Input
                type="text"
                placeholder="e.g. Lab segment"
                value={line}
                maxLength={40}
                onChange={e => setCustomLine(i, e.target.value)}
              />
              <Button
                variant="outline"
                size="sm"
                className="py-0 px-1"
                title="Remove line"
                onClick={() => removeCustomLine(i)}
              >
                <XIcon aria-hidden="true" />
              </Button>
            </div>
          ))}
        </div>
        <Button variant="link" size="sm" className="p-0 mt-1" onClick={addCustomLine}>
          <CirclePlusIcon className="mr-1" aria-hidden="true" />
          Add custom line
        </Button>
        <p className="mt-1 block text-xs text-muted-foreground text-muted-foreground block">
          Shown as extra lines under every node, in order.
        </p>
      </div>

      <div
        className="border rounded p-4 text-center"
        style={{ background: 'var(--tp-bg-subtle)', color: 'var(--tp-text)' }}
      >
        <div className="text-muted-foreground text-sm mb-2">Preview</div>
        <MonitorIcon style={{ fontSize: 24 }} aria-hidden="true" />
        {previewLines.length > 0 ? (
          previewLines.map((line, i) => (
            <div key={i} style={{ fontSize: 11, fontWeight: 500, lineHeight: '13px' }}>
              {line}
            </div>
          ))
        ) : (
          <div className="text-muted-foreground italic" style={{ fontSize: 11 }}>
            No fields selected — IP address will be shown as a fallback.
          </div>
        )}
      </div>
    </SideDrawer>
  );
};
