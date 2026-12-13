// WHY: Tests that inspect the full bundled YAML catalogue import this module without pulling the 490 KB JSON into the app entry chunk.
import { type FamilyCatalog, normalizeCatalog } from "./catalog";
import fallbackJson from "./families.fallback.json";

export const FALLBACK_CATALOG: FamilyCatalog = normalizeCatalog(fallbackJson) as FamilyCatalog;
