import { CaseDashboard } from "../features/dashboard/CaseDashboard";
import { useRoute } from "../state/hooks";

export function IntakePane() {
  const { route } = useRoute();
  if (!route.runId) return <p className="pane-empty">열린 케이스가 없습니다.</p>;
  return <CaseDashboard key={route.runId} runId={route.runId} />;
}
