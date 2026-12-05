/// <reference lib="webworker" />
import { hierarchicalLayout, type LayoutEdge } from './hierarchicalLayout';

// Off the main thread: thousands of hosts take seconds to lay out, and the page stays usable.
self.onmessage = (e: MessageEvent<{ id: number; nodes: string[]; edges: LayoutEdge[] }>) => {
  self.postMessage({ id: e.data.id, positions: hierarchicalLayout(e.data.nodes, e.data.edges) });
};
