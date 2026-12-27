import { lazy, Suspense } from "react";
import { createBrowserRouter, Navigate } from "react-router-dom";
import { Skeleton } from "../components/ui/Skeleton";
import { ScannerPage } from "../features/scanner/pages/ScannerPage";

const ResearchDashboardPage = lazy(
  () => import("../features/research/pages/ResearchDashboardPage"),
);

function RouteLoadingFallback() {
  return (
    <div className="wk-container" style={{ paddingBlock: "64px" }}>
      <Skeleton height="30px" width="260px" />
      <div style={{ height: "16px" }} />
      <Skeleton height="220px" width="100%" />
    </div>
  );
}

export const appRouter = createBrowserRouter([
  {
    path: "/",
    element: <ScannerPage />,
  },
  {
    path: "/research",
    element: (
      <Suspense fallback={<RouteLoadingFallback />}>
        <ResearchDashboardPage />
      </Suspense>
    ),
  },
  {
    path: "*",
    element: <Navigate to="/" replace />,
  },
]);
