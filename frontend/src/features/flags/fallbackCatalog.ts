import { type FamilyCatalog, normalizeCatalog } from "./catalog";
import fallbackJson from "./families.fallback.json";

export const FALLBACK_CATALOG: FamilyCatalog = normalizeCatalog(fallbackJson) as FamilyCatalog;
