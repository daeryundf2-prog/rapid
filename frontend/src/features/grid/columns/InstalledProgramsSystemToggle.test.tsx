import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { InstalledProgramsSystemToggle } from "./InstalledProgramsSystemToggle";

afterEach(cleanup);

describe("InstalledProgramsSystemToggle", () => {
  it("renders nothing when there is no system component to hide", () => {
    const { container } = render(
      <InstalledProgramsSystemToggle hiddenCount={0} isHidden={true} onToggle={() => undefined} />,
    );
    expect(container.querySelector("button")).toBeNull();
  });
});
