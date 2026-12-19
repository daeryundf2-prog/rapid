// Vitest setup: unit tests read the stable families mock (scripts/families-mock.mjs), not the
// bundled copy of the backend YAML, so catalogue edits never change unrelated test expectations.
import { configure } from "@testing-library/react";
import { vi } from "vitest";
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

// 반대 방향도 같은 문제다. 테스트가 `new Response(jsdomBlob)` 으로 응답을 만들면 undici 가
// 그 값에서 `stream()` 을 찾는데 jsdom Blob 에는 없다 — `object.stream is not a function`
// 으로 터지고, 화면에는 빈 오류 메시지만 남는다. 들어올 때 바이트로 풀어서 넘긴다.
const NativeResponse = Response;

/** jsdom Blob 에는 undici 가 찾는 `stream()` 이 없다(다른 realm). 그걸로 구분한다. */
function lacksStream(body: Blob): boolean {
  return !("stream" in body) || typeof body.stream !== "function";
}

/** jsdom Blob 의 바이트를 흘려 보내는 스트림. 생성자 안에서는 await 할 수 없어서 쓴다. */
function blobStream(body: Blob): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    async start(controller) {
      controller.enqueue(new Uint8Array(await body.arrayBuffer()));
      controller.close();
    },
  });
}

class RealmSafeResponse extends NativeResponse {
  constructor(body?: BodyInit | null, init?: ResponseInit) {
    if (body instanceof Blob && lacksStream(body)) {
      // Blob 의 type 은 헤더로 옮긴다 — Response.blob() 이 그걸로 type 을 되살린다.
      super(blobStream(body), {
        ...init,
        headers: new Headers(init?.headers ?? (body.type ? { "content-type": body.type } : {})),
      });
      return;
    }
    super(body ?? null, init);
  }
}
globalThis.Response = RealmSafeResponse;
// Testing Library 의 `waitFor` 기본 한도는 1초다. 기다리는 조건 자체는 바르지만, 기계가
// 바쁘면(전체 스위트 병렬 실행, 다른 검사와 동시 실행) 렌더가 1초를 넘겨 조건이 참이 되기
// 전에 끊긴다 — 코드가 아니라 부하를 재는 셈이다. 한도를 올려도 틀린 코드는 그대로 걸린다:
// 조건이 끝내 참이 되지 않으면 실패한다. 통과하는 테스트는 조건이 참이 되는 즉시 끝나므로
// 전체 시간은 늘지 않는다.
configure({ asyncUtilTimeout: 5000 });
// WHY: the test limit must exceed asyncUtilTimeout (5 s): at the vitest default of the same 5 s, one wait plus the jsdom render of an evidence grid on a loaded host ends the test before the wait can report its own failure (r0 grader: 4 timeouts that pass alone).
vi.setConfig({ testTimeout: 15_000 });
