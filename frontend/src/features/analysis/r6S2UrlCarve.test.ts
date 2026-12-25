import { describe, expect, it } from "vitest";

import { ANALYSIS_FIELDS, buildAnalysisOptions, defaultForm, validateAnalysisForm } from "./analysisForm";
import { formatDuration } from "./kinds";

describe("R6 S2 url-carve image-unallocated source", () => {
  it("offers the source without making it a default", () => {
    const sources = ANALYSIS_FIELDS["url-carve"].find((field) => field.key === "sources");
    expect(sources && "choices" in sources ? sources.choices.map((choice) => choice.id) : []).toContain(
      "image-unallocated",
    );
    const form = defaultForm("url-carve");
    expect(form.sources).toEqual(["pagefile", "unallocated"]);
    expect(buildAnalysisOptions("url-carve", form)).not.toHaveProperty("image_path");
  });

  it("sends image_path and partition_start_sector with image-unallocated", () => {
    const form = {
      ...defaultForm("url-carve"),
      sources: ["image-unallocated"],
      image_path: "D:\\case\\disk.E01",
      partition_start_sector: "2048",
    };
    expect(validateAnalysisForm("url-carve", form)).toEqual({});
    expect(buildAnalysisOptions("url-carve", form)).toMatchObject({
      sources: ["image-unallocated"],
      image_path: "D:\\case\\disk.E01",
      partition_start_sector: 2048,
    });
  });

  it("does not send image options left from an unticked image source (the server says 422)", () => {
    const form = {
      ...defaultForm("url-carve"),
      image_path: "D:\\case\\disk.E01",
      partition_start_sector: "63",
    };
    expect(validateAnalysisForm("url-carve", form)).toEqual({});
    const options = buildAnalysisOptions("url-carve", form);
    expect(options).not.toHaveProperty("image_path");
    expect(options).not.toHaveProperty("partition_start_sector");
  });
});

describe("formatDuration", () => {
  it("carries 60 rounded seconds into the minutes", () => {
    expect(formatDuration(119.6)).toBe("2분 0초");
    expect(formatDuration(59.7)).toBe("1분 0초");
    expect(formatDuration(59.2)).toBe("59초");
    expect(formatDuration(3599.8)).toBe("1시간 0분");
  });
});
