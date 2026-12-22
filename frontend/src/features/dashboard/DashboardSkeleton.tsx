import { WaitPanel } from "../../components/WaitPanel";
import { CARD_IDS, CARD_META } from "./cardCatalog";

/**
 * The final card shells in their final order, skeleton lines inside (review #11): nothing jumps
 * when the data arrives.
 */
export function DashboardSkeleton({ hidden }: { hidden: readonly string[] }) {
  const shells = CARD_IDS.filter((id) => !hidden.includes(id));
  return (
    <div className="dash" data-testid="intake-pane" aria-busy="true">
      <WaitPanel className="floating dash-wait" label="케이스 여는 중…" testId="dash-wait" />
      <div className="dash-grid">
        {shells.map((id) => (
          <section key={id} className="dash-card" aria-label={CARD_META[id].title}>
            <div className="dash-card-head">
              {/* Not a heading yet: the loaded card's own h2 replaces it (one outline). */}
              <span className="dash-card-title-static">{CARD_META[id].title}</span>
            </div>
            <div className="dash-card-body">
              <div className="dash-skeleton" aria-hidden="true">
                <span className="skeleton" style={{ width: "60%" }} />
                <span className="skeleton" style={{ width: "30%" }} />
                <span className="skeleton" style={{ width: "45%" }} />
              </div>
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
