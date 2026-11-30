// Vitest setup: unit tests read the stable families mock (scripts/families-mock.mjs), not the
// bundled copy of the backend YAML, so catalogue edits never change unrelated test expectations.
import { familiesMock } from "../scripts/families-mock.mjs";
import { type FamilyCatalog, normalizeCatalog, pinFallbackCatalogForTests } from "./features/flags/catalog";

pinFallbackCatalogForTests(normalizeCatalog(familiesMock) as FamilyCatalog);

// jsdom 의 전역 Blob 과 undici(fetch 구현)가 만드는 Blob 은 생성자가 서로 다른 realm 에
// 있다. 그래서 `Response.blob()` 이 돌려준 값은 **진짜 Blob 인데도** `instanceof Blob` 이
// 거짓이고, jsdom 의 FileReader·URL.createObjectURL 은 그 값을 "Blob 이 아니다" 라며
// 거부한다. 실제 브라우저에서는 한 realm 이라 일어나지 않는 일이고, 그래서 이 차이로 깨지는
// 테스트는 제품 코드가 아니라 환경을 보고 있는 셈이다.
//
// 여기서 한 번 jsdom 쪽 Blob 으로 다시 감싸 두면 테스트가 실제 브라우저와 같은 조건에서
// 돈다. 내용(바이트)과 type 은 그대로 옮긴다.
const nativeBlob = Response.prototype.blob;
Response.prototype.blob = async function blobInJsdomRealm(this: Response): Promise<Blob> {
  // 타입상으로는 이미 Blob 이라 좁히면 never 가 된다. 다른 realm 의 값일 수 있어서 보는 것이다.
  const value: Blob = await nativeBlob.call(this);
  if (value instanceof Blob) return value;
  const foreign = value as { arrayBuffer(): Promise<ArrayBuffer>; type: string };
  return new Blob([await foreign.arrayBuffer()], { type: foreign.type });
};
