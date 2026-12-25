import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { resetAppStore } from "../../state/store";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { importedJob, REIMPORTS, replaceRun } from "./reimport.testSupport";
import { resetSidNames, useSidName } from "./sidNames";

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetArtifactCountsCache();
  resetSidNames("run-1");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(REIMPORTS)("names an account from the replaced SAM rows after a %s", async (change) => {
  const sid = "S-1-5-21-1-2-3-1001";
  let user = "before";
  installFetch({
    "/runs/import": () => jsonResponse(importedJob("first")),
    "/artifacts": () =>
      jsonResponse({
        artifacts: { "windows-os-account": { artifacts: [{ details: { user_name: user, sid } }], total: 1 } },
      }),
  });
  const { wrapper } = queryWrapper();
  const open = () => renderHook(() => useSidName("run-1", sid));
  const first = open();
  await waitFor(() => expect(first.result.current?.name).toBe("before"));
  first.unmount();
  user = "after";
  await replaceRun(change, wrapper);
  const second = open();
  await waitFor(() => expect(second.result.current?.name).toBe("after"));
});
