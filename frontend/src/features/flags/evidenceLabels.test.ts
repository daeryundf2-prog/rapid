import { expect, it } from "vitest";
import { evidenceLabel, evidenceText } from "./evidenceLabels";

it("names the reason of a flag in Korean and keeps an unknown field as it is", () => {
  expect(evidenceLabel("original_path")).toBe("원래 경로");
  expect(evidenceLabel("some_new_field")).toBe("some_new_field");
  expect(evidenceLabel("host", "ntfs.ads_executable")).toBe("스트림이 붙은 파일");
  expect(evidenceLabel("host", "browser.torrent_site_visit")).toBe("호스트");
});

it("shows a time in the zone of the screen only when the evidence names its zone", () => {
  expect(evidenceText("deleted_at", "2015-03-24T20:11:42.836000+00:00", "Asia/Seoul")).toBe(
    "2015-03-25 05:11:42 KST",
  );
  expect(evidenceText("deleted_at", "2015-03-24T20:11:42", "Asia/Seoul")).toBe("2015-03-24T20:11:42");
  expect(evidenceText("size", "879394", "utc")).toBe("859 KB");
  expect(evidenceText("run_count", "879394", "utc")).toBe("879394");
});
