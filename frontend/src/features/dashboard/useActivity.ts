import { useQuery } from "@tanstack/react-query";
import { useRoute, useTimezone } from "../../state/hooks";
import { formatTimestamp } from "../../utils/time";
import { fetchTimelineHistogram } from "../views/timelineHistogramQuery";
import { activityBars, inclusiveTo } from "./overviewModel";

export function useActivity(runId: string, enabled: boolean) {
  const { route, navigate } = useRoute();
  const { timezone } = useTimezone();
  // WHY: The chart and pivot must count the same population of timestamps with known zones.
  const histogram = useQuery({
    queryKey: ["timeline-histogram", runId, "kind", "instants"],
    queryFn: ({ signal }) => fetchTimelineHistogram(runId, signal, { group: "kind", instants: "1" }),
    enabled,
    staleTime: 60_000,
    retry: false,
  });
  const activity = activityBars(histogram.data, timezone);
  const openRange = (fromMs: number, toMs: number) =>
    navigate({
      runId,
      collection: "timeline",
      from: new Date(fromMs).toISOString(),
      to: inclusiveTo(toMs),
      ...(route.tz ? { tz: route.tz } : {}),
    });
  const clock = (ms: number) => formatTimestamp(new Date(ms), timezone, { precision: "minute" }).slice(11);
  return { histogram, activity, openRange, clock, timezone };
}
