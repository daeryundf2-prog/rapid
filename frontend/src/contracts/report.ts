// WHY: the server's export request schema (CaseReportCreateRequest / ReviewerBundleCreateRequest / submission-manifest max_items, le=5000) refuses a report that leaves any included item out, so one export carries at most this many.
export const REPORT_MAX_ITEMS = 5000;
