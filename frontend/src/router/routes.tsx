import { Navigate, createBrowserRouter, useLocation } from 'react-router-dom';
import { MainLayout } from '@components/common/Layout';
import { RouteErrorBoundary } from '@components/common/RouteErrorBoundary';
import { HomePage } from '@pages/Home';
import { ProtocolReferencePage } from '@pages/Reference/ProtocolReferencePage';
import { AnalysisPage } from '@pages/Analysis';
import { AnalysisOverview } from '@pages/Analysis/AnalysisOverview';
import { ConversationPage } from '@pages/Conversation';
import { StoryPage } from '@pages/Story';
import { AttackPage } from '@pages/Attack/AttackPage';
import { ArtifactsPage } from '@pages/Artifacts';
import { HuntPage } from '@pages/Hunt';
import { NetworkDiagramPage } from '@pages/NetworkDiagram';
import { ComparePage } from '@pages/Compare/ComparePage';
import { FileTabPage } from '@pages/Analysis/FileTabPage';
import { NotFoundPage } from '@pages/NotFound';
import { MonitorPage } from '@pages/Monitor/MonitorPage';
import { NetworkDetailPage } from '@pages/Monitor/NetworkDetailPage';
import { SystemPage } from '@pages/System';

/** /system (and /system?tab=…) to the Settings page it became. */
function SystemRedirect() {
  const { search } = useLocation();
  return <Navigate to={`/settings${search}`} replace />;
}

export const router = createBrowserRouter([
  {
    path: '/',
    element: <MainLayout />,
    errorElement: <RouteErrorBoundary />,
    children: [
      {
        index: true,
        element: <HomePage />,
      },
      {
        path: 'analysis/:fileId',
        element: <AnalysisPage />,
        errorElement: <RouteErrorBoundary />,
        // errorElement on each child tab so a throw renders inside AnalysisPage's
        // <Outlet> (keeping the header/tabs), instead of replacing the whole shell.
        children: [
          {
            index: true,
            element: <AnalysisOverview />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            path: 'conversations',
            element: <ConversationPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            path: 'story',
            element: <StoryPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            // The ATT&CK tab (#1478): every tactic, its techniques, each host's flow.
            path: 'attack',
            element: <AttackPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            // The Filter Generator is folded into Story's chat (#1161): it writes a filter and checks
            // it on the capture. Old links land on Story.
            path: 'filter-generator',
            element: <Navigate to="../story" replace />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            path: 'network-diagram',
            element: <NetworkDiagramPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            path: 'file',
            element: <FileTabPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            // Everything the capture revealed (#1528); Files is its first section.
            path: 'artifacts/:section?',
            element: <ArtifactsPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            // Group, count and pivot over the capture's facts (#1491).
            path: 'hunt',
            element: <HuntPage />,
            errorElement: <RouteErrorBoundary />,
          },
          {
            // The Files tab moved into Artifacts (#1528). Old links and bookmarks land there.
            path: 'extracted-files',
            element: <Navigate to="../artifacts/files" replace />,
          },
          {
            // The Cluster tab is folded into the Overview ("Where the traffic goes" and the flows
            // between organisations), now that the diagram draws every host. Old links, and the
            // even older network-intelligence ones (#745), land on the Overview.
            path: 'network-cluster',
            element: <Navigate to=".." replace />,
          },
          {
            path: 'network-intelligence',
            element: <Navigate to=".." replace />,
          },
        ],
      },
      {
        path: 'compare',
        element: <ComparePage />,
      },
      {
        path: 'monitor',
        element: <MonitorPage />,
      },
      {
        path: 'monitor/:networkId',
        element: <NetworkDetailPage />,
      },
      {
        path: 'settings',
        element: <SystemPage />,
      },
      {
        path: 'reference/protocols',
        element: <ProtocolReferencePage />,
      },
      {
        // The protocol reference used to be a static page; old links and bookmarks land on it.
        path: 'ndpi-reference.html',
        element: <Navigate to="/reference/protocols" replace />,
      },
      {
        // The System page became Settings: old links still land there, tab and all.
        path: 'system',
        element: <SystemRedirect />,
      },
      {
        path: '*',
        element: <NotFoundPage />,
      },
    ],
  },
]);
