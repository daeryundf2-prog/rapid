import { useEffect } from "react";
import { announce } from "../a11y";
import { Icon } from "../icons";
import { useAppStore } from "../state/store";

/** WHY: evidence: without it a screen of a program that is gone keeps saying that the evidence is being processed. */
export function ConnectionLost() {
  const lost = useAppStore((s) => s.runsStatus === "error" && !s.runsUnauthorized);
  useEffect(() => {
    if (lost) announce("Rapid와 연결이 끊겼습니다.", { politeness: "assertive" });
  }, [lost]);
  if (!lost) return null;
  return (
    <p className="connection-lost" data-testid="connection-lost">
      <Icon name="error" size={16} />
      Rapid와 연결이 끊겼습니다. 화면의 처리 상태는 마지막으로 받은 것이며 지금은 다를 수 있습니다. 프로그램이
      꺼졌다면 다시 켜고(Windows는 start-rapidtriage.bat) 새로 열린 화면에서 ‘이어서 실행’을 누르세요.
    </p>
  );
}
