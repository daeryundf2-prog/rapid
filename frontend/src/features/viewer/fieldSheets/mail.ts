import { type FieldDef, t } from "./model";

export const MAIL_CORE: FieldDef[] = [
  { key: ["subject"], label: "제목" },
  { key: ["from"], label: "보낸 사람" },
  { key: ["to"], label: "받는 사람" },
  { key: ["cc"], label: "참조" },
  { key: ["bcc"], label: "숨은 참조" },
  t(["submit_time"], "보낸 시각(제출)", "sent"),
  t(["delivery_time"], "배달 시각", "received"),
  {
    key: [],
    label: "Date 헤더",
    // WHY: Outlook artifacts keep the submit or delivery time in `date`; only without those is it the header's own text.
    derive: ({ submit_time, delivery_time, date }) =>
      date && !submit_time && !delivery_time ? { value: date, from: "date" } : null,
  },
  t(["timestamp"], "내보내기에 적힌 시각", "sent"),
  { key: ["tsZone"], label: "시간대" },
  { key: ["folder"], label: "폴더" },
  { key: ["attachment_count"], label: "첨부", format: "number" },
];
