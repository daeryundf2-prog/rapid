# 배포 묶음에 든 제3자 프로그램과 라이선스

Windows 배포 묶음에 함께 들어가는 다른 사람의 프로그램, 글꼴, 자료를 적은 표입니다. 법률 의견이 아닙니다.

- 조사한 묶음: 2026-12-26에 만든 시험판 `rapidtriage-0.2.0-windows-x64.zip`(SHA-256 `33b19fc3…60a9c1`)
- 근거: 묶음 안의 패키지 정보와 라이선스 파일, `scripts/windows-bundle/requirements-cp312-win_amd64.txt`, `frontend/package-lock.json`, `engines/rust/Cargo.lock`, `scripts/third-party-licenses.json`
- 묶음에 드는 라이선스 전문은 `THIRD-PARTY-NOTICES.txt`에 있습니다. 조사한 시험판의 고지에 빠져 있던 것은 그 뒤에 `scripts/third-party-notices.py`와 `scripts/build-windows-bundle.py`를 고쳐 넣었고, 다음 묶음부터 들어갑니다. 새 묶음을 만들면 이 표도 다시 확인해야 합니다.

## 1. 한눈에 보기

| 갈래 | 수 | 라이선스 |
|---|---|---|
| Python 패키지 | 27 | LGPL-3.0-or-later 1개(`libewf-python`), 나머지는 MIT, BSD, Apache-2.0, PSF-2.0 계열 |
| Python 실행 환경 | 1 | PSF-2.0과 그 안의 구성 요소(3절) |
| 콘솔 패키지와 글꼴 | 18 | MIT 16개, OFL-1.1 글꼴 2개 |
| Rust 크레이트와 표준 라이브러리 | 50 | MIT, Apache-2.0, Unicode-3.0 등 |
| 옮겨 쓴 코드와 자료 | 2 | Python-2.0, BSD-3-Clause(6절) |

**묶음에서 GPL이나 AGPL로 배포되는 프로그램은 찾지 못했습니다.** 상업 이용을 금지하는 조건도 찾지 못했습니다. `dissect.ntfs`(AGPL-3.0-or-later)와 Sleuth Kit은 묶음에 없습니다.

## 2. Python 패키지

| 이름 | 버전 | 라이선스 | 쓰는 곳 | 든 라이선스 파일 |
|---|---|---|---|---|
| annotated-doc | 0.0.7 | MIT | FastAPI가 씀 | 1개 |
| annotated-types | 0.8.0 | MIT | Pydantic이 씀 | 1개 |
| anyio | 4.16.0 | MIT | 웹 서버 | 1개 |
| click | 8.5.1 | BSD-3-Clause | 웹 서버 명령줄 | 1개 |
| dissect.util | 3.24 | Apache-2.0 | 압축된 Windows 검색 DB 값 풀기 | 1개 |
| et_xmlfile | 2.0.0 | MIT | 엑셀 저장 | 2개 |
| fastapi | 0.168.4 | MIT | 웹 API | 1개 |
| h11 | 0.16.0 | MIT | 웹 서버 | 1개 |
| httptools | 0.9.0 | MIT | 웹 서버 | 3개 |
| idna | 3.22 | BSD-3-Clause | 웹 서버 | 1개 |
| libewf-python | 20260924 | LGPL-3.0-or-later | E01 이미지 읽기 | 2개 |
| openpyxl | 3.1.5 | MIT | 엑셀 저장 | 1개 |
| opentelemetry-api | 1.45.3 | Apache-2.0 | FastAPI가 씀 | 1개 |
| pillow | 13.0.0 | MIT-CMU | 사진 미리보기 | 1개 |
| pyarrow | 27.0.0 | Apache-2.0 | Parquet 저장 | 1개 |
| pycryptodome | 4.8.0 | BSD-2-Clause AND Unlicense AND MIT | 암호 풀기 | 3개 |
| pydantic | 2.14.4 | MIT | 웹 API | 1개 |
| pydantic_core | 2.50.5 | MIT | 웹 API | 1개 |
| python-dotenv | 1.2.4 | BSD-3-Clause | 웹 서버 | 1개 |
| PyYAML | 6.0.5 | MIT | 규칙 파일 읽기 | 1개 |
| starlette | 1.11.2 | BSD-3-Clause | 웹 API | 1개 |
| typing_extensions | 4.16.0 | PSF-2.0 | 웹 API | 1개 |
| typing-inspection | 0.4.5 | MIT | 웹 API | 1개 |
| tzdata | 2026.6 | Apache-2.0 | 시간대 | 2개 |
| uvicorn | 0.58.0 | BSD-3-Clause | 웹 서버 | 1개 |
| watchfiles | 1.3.0 | MIT | 웹 서버 | 1개 |
| websockets | 17.4 | BSD-3-Clause | 웹 서버 | 1개 |

## 3. Python 실행 환경과 Microsoft 파일

| 구성 요소 | 라이선스 | 확인한 곳 |
|---|---|---|
| CPython 3.12.10 (python.org의 embeddable 묶음) | PSF-2.0 | `app/python/LICENSE.txt` |
| OpenSSL 3 (`libcrypto-3.dll`, `libssl-3.dll`) | Apache-2.0 | 같은 파일 |
| libffi, bzip2, expat 등 | MIT 또는 BSD 계열 | 같은 파일과 CPython 문서의 `license.rst` |
| SQLite (`sqlite3.dll`) | public domain | SQLite의 공개 안내(https://www.sqlite.org/copyright.html). 묶음 안에는 근거 파일이 없음 |
| `vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140*.dll` | Microsoft 재배포 조건 | `app/python/LICENSE.txt`의 "Additional Conditions for this Windows binary build" |

## 4. 콘솔에 포함된 패키지와 글꼴

| 이름 | 버전 | 라이선스 |
|---|---|---|
| @fontsource-variable/jetbrains-mono | 5.3.0 | OFL-1.1 |
| @tanstack/query-core | 5.103.2 | MIT |
| @tanstack/react-query | 5.103.2 | MIT |
| @tanstack/react-store | 0.11.1 | MIT |
| @tanstack/react-table | 9.2.4 | MIT |
| @tanstack/react-virtual | 3.14.13 | MIT |
| @tanstack/store | 0.11.1 | MIT |
| @tanstack/table-core | 9.2.4 | MIT |
| @tanstack/virtual-core | 3.17.11 | MIT |
| pdfjs-dist (글자표, Foxit 글꼴, 스캔 그림 풀이, core-js 3.51.0 포함) | 6.5.438 | Apache-2.0, BSD-3-Clause, BSD-2-Clause, MIT |
| pretendard | 1.3.9 | OFL-1.1 |
| react | 19.3.0 | MIT |
| react-dom | 19.3.0 | MIT |
| react-resizable-panels | 4.13.3 | MIT |
| rolldown | 1.2.10 | MIT |
| scheduler | 0.28.0 | MIT |
| use-sync-external-store | 1.7.0 | MIT |
| vite | 8.3.0 | MIT |
| zustand | 5.0.15 | MIT |

`@types/react`와 `csstype`은 잠금 파일에 있지만 형식 정의라서 배포되는 콘솔에는 들어가지 않습니다. `@napi-rs/canvas`는 pdf.js를 Node.js에서 쓸 때만 필요한 것이라 들어가지 않습니다. pdf.js에 딸린 Liberation 글꼴은 GPL이라 넣지 않았습니다.

## 5. Rust 엔진에 포함된 크레이트

| 라이선스 | 수 | 이름 |
|---|---|---|
| (MIT OR Apache-2.0) AND Unicode-3.0 | 1 | unicode-ident 1.0.24 |
| (MIT OR Apache-2.0) AND Unicode-3.0 AND Apache-2.0 WITH LLVM-exception | 1 | Rust standard library 1.100.1 |
| 0BSD OR MIT OR Apache-2.0 | 1 | adler2 2.0.1 |
| Apache-2.0 OR MIT | 2 | autocfg 1.5.1, portable-atomic 1.15.0 |
| Apache-2.0 WITH LLVM-exception | 1 | target-lexicon 0.12.16 |
| MIT | 4 | generic-array 0.14.7, memoffset 0.9.1, simd-adler32 0.3.10, zmij 1.0.21 |
| MIT OR Apache-2.0 | 37 | block-buffer 0.10.4, cfg-if 1.0.5, cpufeatures 0.2.17, crc32fast 1.5.6, crossbeam-deque 0.8.8, crossbeam-epoch 0.9.21, crossbeam-utils 0.8.23, crypto-common 0.1.7, digest 0.10.7, either 1.19.0, flate2 1.1.11, heck 0.5.0, indoc 2.0.7, itoa 1.0.18, libc 0.2.189, md-5 0.10.6, once_cell 1.21.4, proc-macro2 1.0.106, pyo3 0.22.6, pyo3-build-config 0.22.6, pyo3-ffi 0.22.6, pyo3-macros 0.22.6, pyo3-macros-backend 0.22.6, quote 1.0.45, rayon 1.12.0, rayon-core 1.13.0, rustversion 1.0.23, serde 1.0.228, serde_core 1.0.228, serde_derive 1.0.228, serde_json 1.0.149, sha1 0.10.7, sha2 0.10.9, syn 2.0.117, typenum 1.20.1, unindent 0.2.4, version_check 0.9.5 |
| MIT OR Zlib OR Apache-2.0 | 1 | miniz_oxide 0.9.1 |
| Unlicense OR MIT | 2 | aho-corasick 1.1.4, memchr 2.8.0 |

"A OR B"는 받는 쪽이 고를 수 있다는 뜻입니다.

## 6. 옮겨 쓴 코드와 자료

| 무엇 | 라이선스 | 있는 곳 |
|---|---|---|
| CPython 3.12 `difflib`를 Rust로 옮긴 코드 | Python-2.0 | `engines/rust/crates/rapid-textdup/LICENSE.txt`, 고지문 |
| TinyASR(한국어 받아쓰기 엔진, 외부 저장소의 고정된 커밋을 실행 파일로 빌드) | Apache-2.0 | `engines/tinyasr/LICENSE.txt`, 고지문 |
| Adobe CID 문자표(PDF 글자 읽기) | BSD-3-Clause | `rapidtriage/core/pdf_cid_maps/LICENSE.txt`, 고지문 |
| Pretendard 글꼴(PDF 보고서) | OFL-1.1 | `rapidtriage/core/report_fonts/LICENSE-Pretendard.txt`, 고지문 |

소스의 주석은 파일 형식을 확인한 다른 공개 프로젝트도 가리킵니다. 그 코드를 옮겼는지는 이 표를 만들며 한 줄씩 대조하지 않았습니다(확인 못 함).

## 7. 다른 패키지 안에 다시 들어 있는 것

### 7.1 Pillow

Pillow가 함께 넣은 구성 요소 목록(SBOM)입니다.

| 라이선스 | 수 | 이름 |
|---|---|---|
| 0BSD | 1 | pythoncapi_compat |
| BSD-2-Clause | 2 | OpenJPEG 2.5.4, libavif 1.4.2 |
| BSD-3-Clause | 2 | libwebp 1.6.0, pybind11 |
| FTL | 1 | FreeType 2.14.3 |
| GPL-3.0-or-later | 1 | libimagequant 4.4.1 |
| IJG / BSD-3-Clause | 1 | libjpeg / libjpeg-turbo 3.2.0 |
| LGPL-2.1-or-later | 1 | FriBiDi 1.0.17 |
| MIT | 3 | HarfBuzz 14.5.0, Little CMS 2 2.19.1, raqm 0.11.0 |
| MIT-CMU | 9 | PIL._avif 13.0.0, PIL._imaging 13.0.0, PIL._imagingcms 13.0.0, PIL._imagingft 13.0.0, PIL._imagingmath 13.0.0, PIL._imagingmorph 13.0.0, PIL._imagingtk 13.0.0, PIL._webp 13.0.0, fribidi-shim 1.x |
| X11 | 1 | libxcb 1.17.0 |
| Zlib | 1 | zlib 2.3.3 |
| libtiff | 1 | libtiff 4.7.2 |

- `libimagequant`(GPL-3.0-or-later)는 목록에 있지만 **이 묶음의 Pillow에는 들어 있지 않습니다.** 묶음의 Python에서 `PIL.features.check("libimagequant")`가 `False`이고, Pillow의 실행 파일 8개에도 그 이름이 없습니다.
- `FriBiDi`(LGPL-2.1-or-later)도 들어 있지 않습니다. 분석 PC에 따로 있을 때만 불러옵니다.
- FreeType은 FTL과 GPL-2.0 가운데 고를 수 있어 FTL을 고릅니다. FTL은 제품 문서에 FreeType을 썼다고 밝히도록 합니다. 고지문의 Pillow 라이선스 전문에 들어 있습니다.

### 7.2 pydantic_core

| 라이선스 | 수 | 이름 |
|---|---|---|
| (MIT OR Apache-2.0) AND Unicode-DFS-2016 | 1 | unicode-ident 1.0.12 |
| Apache-2.0 OR MIT | 9 | autocfg 1.3.0, equivalent 1.0.3, idna_adapter 1.2.0, indexmap 2.14.0, portable-atomic 1.6.0, utf16_iter 1.0.5, utf8_iter 1.0.4, uuid 1.23.4, write16 1.0.0 |
| Apache-2.0 WITH LLVM-exception | 1 | target-lexicon 0.13.4 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 2 | wasi 0.14.2+wasi-0.2.4, wit-bindgen-rt 0.39.0 |
| BSD-2-Clause OR Apache-2.0 OR MIT | 2 | zerocopy 0.8.25, zerocopy-derive 0.8.25 |
| MIT | 12 | bitvec 1.0.1, funty 2.0.0, jiter 0.19.0, lru 0.18.5, radium 0.7.0, speedate 0.18.0, strum 0.28.0, strum_macros 0.28.0, synstructure 0.13.1, tap 1.0.1, wyz 0.5.1, zmij 1.0.6 |
| MIT OR Apache-2.0 | 51 | ahash 0.8.12, arrayvec 0.7.8, base64 0.23.1, bitflags 2.9.1, bumpalo 3.19.0, cfg-if 1.0.0, displaydoc 0.2.5, enum_dispatch 0.3.13, form_urlencoded 1.2.2, getrandom 0.3.3, hashbrown 0.17.1, heck 0.5.0, hex 0.4.3, idna 1.1.0, itoa 1.0.11, js-sys 0.3.77, lexical-parse-float 1.0.6, lexical-parse-integer 1.0.6, lexical-util 1.0.7, libc 0.2.185, log 0.4.27, num-bigint 0.4.6, num-integer 0.1.46, num-traits 0.2.19, once_cell 1.21.3, percent-encoding 2.3.2, proc-macro2 1.0.107, pyo3 0.30.1, pyo3-build-config 0.30.1, pyo3-ffi 0.30.1, pyo3-macros 0.30.1, pyo3-macros-backend 0.30.1, quote 1.0.44, regex 1.13.1, regex-automata 0.4.18, regex-syntax 0.8.11, serde 1.0.229, serde_core 1.0.229, serde_derive 1.0.229, serde_json 1.0.151, smallvec 1.16.2, stable_deref_trait 1.2.0, syn 2.0.82, syn 3.0.6, url 2.5.8, version_check 0.9.5, wasm-bindgen 0.2.100, wasm-bindgen-backend 0.2.100, wasm-bindgen-macro 0.2.100, wasm-bindgen-macro-support 0.2.100, wasm-bindgen-shared 0.2.100 |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1 | r-efi 5.2.0 |
| Unicode-3.0 | 19 | icu_collections 1.5.0, icu_locid 1.5.0, icu_locid_transform 1.5.0, icu_locid_transform_data 1.5.0, icu_normalizer 1.5.0, icu_normalizer_data 1.5.0, icu_properties 1.5.1, icu_properties_data 1.5.0, icu_provider 1.5.0, icu_provider_macros 1.5.0, litemap 0.7.3, tinystr 0.7.6, writeable 0.5.5, yoke 0.7.4, yoke-derive 0.7.4, zerofrom 0.1.4, zerofrom-derive 0.1.4, zerovec 0.10.4, zerovec-derive 0.10.3 |
| Unlicense OR MIT | 2 | aho-corasick 1.1.3, memchr 2.7.4 |
| Zlib | 1 | foldhash 0.2.0 |

### 7.3 watchfiles

| 라이선스 | 수 | 이름 |
|---|---|---|
| (MIT OR Apache-2.0) AND Unicode-DFS-2016 | 1 | unicode-ident 1.0.12 |
| Apache-2.0 WITH LLVM-exception | 1 | target-lexicon 0.13.5 |
| CC0-1.0 | 1 | notify 8.0.0 |
| MIT OR Apache-2.0 | 20 | cfg-if 1.0.0, crossbeam-channel 0.5.15, crossbeam-utils 0.8.19, filetime 0.2.24, heck 0.5.0, libc 0.2.169, log 0.4.22, notify-types 2.0.0, once_cell 1.21.3, proc-macro2 1.0.81, pyo3 0.29.0, pyo3-build-config 0.29.0, pyo3-ffi 0.29.0, pyo3-macros 0.29.0, pyo3-macros-backend 0.29.0, quote 1.0.45, syn 2.0.60, windows-sys 0.59.0, windows-targets 0.52.6, windows_x86_64_msvc 0.52.6 |
| Unlicense OR MIT | 3 | same-file 1.0.6, walkdir 2.5.0, winapi-util 0.1.9 |

목록에는 빌드할 때만 쓰는 크레이트도 있습니다. 실제 파일에 무엇이 남았는지는 확인 못 함입니다.

### 7.4 그 밖

| 패키지 | 안에 든 것 | 상태 |
|---|---|---|
| dissect.util | 소스 묶음의 `Cargo.lock`에 적힌 Rust 크레이트 26개. `lz4_flex`, `lzokay-native`, `byteorder`, `twox-hash`, `pyo3` 등 | 모두 MIT, Apache-2.0, Unlicense, Unicode 계열. 이름과 전문은 고지문에 있음 |
| libewf-python | 실행 파일 안에서 `libbfio`, bzip2, Deflate 코드의 흔적 | 전체 구성은 확인 못 함 |
| pyarrow | Apache-2.0, BSD, MIT, Zope Public License 2.1 등의 구성 요소 | 패키지의 `LICENSE.txt`에 전문이 있음 |
| pyarrow | 패키지의 `LICENSE.txt`에 없는 C++ 라이브러리 9개: abseil-cpp, bzip2, curl, mimalloc, nlohmann-json, simdjson, uriparser, utf8proc, xsimd | 이름, 버전, 전문을 고지문에 따로 넣음. 버전은 pyarrow 27.0.0의 공개 빌드 설정에서 가져옴. abseil-cpp, bzip2, curl, nlohmann-json, simdjson은 실행 파일 안의 버전과 같음. mimalloc, uriparser, utf8proc, xsimd의 버전은 실행 파일에서 확인하지 못함 |
| pyarrow | 클라우드 저장소와 원격 전송 부분(Amazon, Google, Microsoft, gRPC 라이브러리) | Rapid이 쓰지 않아 묶음에서 뺌. 고지문의 pyarrow 전문에는 gRPC 등의 이름이 남아 있음 |
| pycryptodome | public domain, BSD-2-Clause, MIT | 패키지에 전문이 있음 |

## 8. 배포할 때 지킬 것

| 대상 | 할 일 | 지금 |
|---|---|---|
| MIT, BSD, Apache-2.0, PSF, OFL, Unicode | 저작권 표시와 라이선스 전문을 함께 준다 | 2~6절은 `THIRD-PARTY-NOTICES.txt`나 자료 옆의 파일에 있음 |
| Rust 크레이트를 품은 Python 패키지(7.2~7.4) | 안에 든 크레이트의 전문도 함께 준다 | 고지문에 있음. 웹어셈블리에서만 쓰는 `wasi`, `wit-bindgen-rt`는 뺌 |
| `libewf-python`(LGPL-3.0-or-later) | 라이선스 전문과 사용 사실을 알리고, 그 버전의 소스를 받을 방법을 주고, 바꾼 라이브러리로 갈아 끼울 수 있게 한다. 계약으로 그 목적의 역설계를 막지 않는다 | 전문은 있음. 따로 떨어진 파일(`pyewf.cp312-win_amd64.pyd`)이라 갈아 끼울 수 있는 구조임. 소스를 받는 주소도 고지문에 적음(PyPI의 `libewf_python-20260924.tar.gz`) |
| Microsoft 재배포 파일 | 최종 사용자가 Microsoft 쪽 조건만큼 보호하는 약정에 동의하게 한다 | 사용자와 맺는 계약에서 다룸 |
| Apache-2.0 | `NOTICE` 파일이 있으면 함께 준다 | pyarrow의 것은 고지문에 있음 |
| OFL 글꼴 | 글꼴만 따로 팔지 않는다 | 해당 없음 |

## 9. 묶음에 없고 사용자가 따로 설치하는 프로그램

Rapid은 이 프로그램들을 담지 않고, 설치되어 있으면 실행하거나 그 결과를 읽습니다. **함께 넣어 팔 계획이 생기면 그때 조건을 다시 확인해야 합니다.**

| 이름 | 라이선스(각 프로젝트의 공개 저장소에서 확인) | 함께 배포할 때 |
|---|---|---|
| Sleuth Kit | 도구마다 다름: IBM Public License, Common Public License, 일부 GPL | 소스 제공 의무가 있음 |
| qemu-img | GPL-2.0 | 소스 제공 의무가 있음 |
| 7-Zip | LGPL, 일부 BSD, RAR 부분은 unRAR 제한 | 소스 제공과 unRAR 제한 |
| Tesseract | Apache-2.0. 언어 자료는 확인 못 함 | 고지 |
| Volatility 3(사용자가 실행한 결과를 읽음) | Volatility Software License 1.0 | 이 소프트웨어로 만든 것의 소스 공유 조건이 있음 |
| SQLCipher, YARA | BSD-3-Clause | 고지 |
| ewfmount(libewf) | LGPL-3.0 | 소스 제공 |
| FFmpeg, readpst, pffexport, openssl 명령 | 확인 못 함 | 확인 필요 |
| TinyASR 한국어 모델(사용자가 단추를 누를 때 내려받음) | Apache-2.0 | 고지 |
| Silero VAD 모델(위와 함께 내려받음) | MIT | 고지. 전문은 `rapidtriage/licenses/silero-vad.txt` |
| `dissect.ntfs`(개발용 비교 엔진) | AGPL-3.0-or-later | **넣지 않는다** |
| OpenCV, pytesseract, NumPy, Whisper(블랙박스 영상 도구용) | 확인 못 함 | 확인 필요 |
