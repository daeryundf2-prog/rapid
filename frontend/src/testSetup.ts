// Vitest setup: unit tests read the stable families mock (scripts/families-mock.mjs), not the
// bundled copy of the backend YAML, so catalogue edits never change unrelated test expectations.
import { configure } from "@testing-library/react";
import { familiesMock } from "../scripts/families-mock.mjs";
import { type FamilyCatalog, normalizeCatalog, pinFallbackCatalogForTests } from "./features/flags/catalog";

pinFallbackCatalogForTests(normalizeCatalog(familiesMock) as FamilyCatalog);

// Testing Library 의 `waitFor` 기본 한도는 1초다. 기다리는 조건 자체는 바르지만, 기계가
// 바쁘면(전체 스위트 병렬 실행, 다른 검사와 동시 실행) 렌더가 1초를 넘겨 조건이 참이 되기
// 전에 끊긴다 — 코드가 아니라 부하를 재는 셈이다. 한도를 올려도 틀린 코드는 그대로 걸린다:
// 조건이 끝내 참이 되지 않으면 실패한다. 통과하는 테스트는 조건이 참이 되는 즉시 끝나므로
// 전체 시간은 늘지 않는다.
configure({ asyncUtilTimeout: 5000 });
