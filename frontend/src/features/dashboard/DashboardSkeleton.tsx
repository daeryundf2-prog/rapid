import { WaitPanel } from "../../components/WaitPanel";
import { CARD_IDS, CARD_TITLE } from "./cardCatalog";

export function DashboardSkeleton() {
  // The final card shells in their final order, skeleton lines inside (review #11): nothing
  // jumps when the data arrives.
  return (
    <div className="dash" data-testid="intake-pane" aria-busy="true">
      <WaitPanel className="floating dash-wait" label="케이스 여는 중…" testId="dash-wait" />
      <div className="dash-grid">
        {CARD_IDS.map((id) => (
          <section key={id} className="dash-card" aria-label={CARD_TITLE[id]}>
            <div className="dash-card-head">
              {/* Not a heading yet: the loaded card's own h2 replaces it (one outline). */}
              <span className="dash-card-title-static">{CARD_TITLE[id]}</span>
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
