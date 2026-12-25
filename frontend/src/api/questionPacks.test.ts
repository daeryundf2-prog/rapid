import { describe, expect, it } from "vitest";
import type { QuestionPack } from "./questionPacks";
import { searchFromQuestion } from "./questionSearch";

const pack = (over: Partial<QuestionPack> = {}): QuestionPack => ({
  id: "exfil-cloud-upload",
  question: "클라우드에 자료를 올린 기록이 있나?",
  category: "유출",
  keyword_packs: ["exfiltration"],
  keywords: ["업로드"],
  expanded_keywords: ["mega.nz", "dropbox", "업로드"],
  collections: ["artifacts", "timeline", "search"],
  artifact_kinds: ["cloud-sync"],
  event_ids: [],
  extensions: [".zip", "7z"],
  references: ["MITRE ATT&CK T1567"],
  note: "동기화 폴더는 업로드와 구분되지 않는다.",
  source_ref: "builtin",
  ...over,
});

describe("searchFromQuestion", () => {
  it("maps collections to search sources and drops the ones that are not a scope", () => {
    expect(searchFromQuestion(pack()).options.sources).toEqual(["artifacts", "timeline"]);
    expect(searchFromQuestion(pack({ collections: ["docs", "files"] })).options.sources).toEqual([
      "documents",
      "files",
    ]);
    // derived / registry have no search scope of their own: the search stays unscoped.
    expect(searchFromQuestion(pack({ collections: ["derived", "registry"] })).options.sources).toEqual([]);
  });

  it("adds the browser (web) scope when the question asks about browser artifacts", () => {
    // core/search.py keeps browser rows in the `web` source: `artifacts` alone never returns them.
    const browser = pack({
      collections: ["artifacts", "timeline"],
      artifact_kinds: ["browser", "browser-history"],
    });
    expect(searchFromQuestion(browser).options.sources).toEqual(["artifacts", "timeline", "web"]);
    // An unscoped question already covers the web source.
    expect(searchFromQuestion({ ...browser, collections: ["derived"] }).options.sources).toEqual([]);
    expect(searchFromQuestion(pack()).options.sources).not.toContain("web");
  });
});
