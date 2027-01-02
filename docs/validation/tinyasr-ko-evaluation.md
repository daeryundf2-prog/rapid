# 오프라인 한국어 받아쓰기 도입 평가

**결정: TinyASR을 선택 가능한 한국어 경로로 넣는다.** 8 kHz 전화 모사에서 CER은 11.60% → 5.52%. 사전에 정한 허용선은 Whisper 대비 +5%p였다. 두 사람 대화의 전화 모사에서도 6.79% → 2.86%. 아래 결과는 공개 자료에 대한 엔지니어링 비교이며 실제 사건·통화 정확도나 출시 증거가 아니다.

## 방법

- macOS arm64, Apple M4, 16 GiB, FFmpeg 9.0.1. `openai-whisper` 20250625 / torch 2.16.0 CPU FP32, 기존 Rapid 기본 다국어 `small`을 격리 설치했다. 이 환경에 기존 Whisper 모델 캐시가 없었다. `small.pt`: SHA-256 `9ecf779972d90ba49c06d968637d720dd632c55bbf19d441fb42bf17a411e794`.
- TinyASR `82df8aaa266baacd80f54f80459028dd24e55b31`, API 10, release, 파일 모드 beam 4, Silero VAD, `ko` 강제. 압축 `ko.tzf.gz` SHA-256 `90628502ceb88b0d06f7d47a0d01f2a2c5be7ff5df940050c8a58837396a24f0`, `silero_vad.onnx.gz` SHA-256 `4f4fd094f7d05a852d037c5c190c91fd2c0b87047f4f788da63ad7322e7fbc13`.
- 두 엔진 각각 CPU 스레드 4개, 새 프로세스에서 모델 1회 로드. Rapid `dashcam_tools.stt.transcribe_video()`의 동일한 해시·16 kHz 모노 추출·사이드카 경로를 사용했다. TinyASR은 측정 전용 C API 어댑터를 연결했다. Whisper 디코딩은 기존 Python 기본값 그대로다. `sandbox-exec`의 `deny network*`로 UDP 요청 실패를 매 실행에서 확인했다. 모델 다운로드 및 빌드 시간 제외.
- [FLEURS 한국어 test](https://huggingface.co/datasets/google/fleurs/tree/70bb2e84b976b7e960aa89f1c648e09c59f894dd/data/ko_kr), Google, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): 4–9초, 문장 ID 중복 제외, 성별 데이터셋 표기별 처음 6개씩. 같은 녹음에 300–3400 Hz 필터, 8 kHz G.711 μ-law를 적용해 전화 음질을 모사했다. 별도의 잡음 조건은 난수 시드를 고정한 백색 잡음, 전체 파일 RMS SNR 5 dB다.
- [미 국무부 FSI Korean Basic Course 원판](https://www.fsi-language-courses.org/fsi-korean-basic-course-original/), 미국 퍼블릭 도메인: Unit 2/3/4의 첫 2인 역할 대화, 녹음에서 소개·훈련 부분은 제외하고 교재 답안(인쇄 38/40, 60/62, 80/82쪽) 사용. 원본 음질과 같은 전화 모사를 각각 측정했다. 실제 통화가 아니다.
- CER = NFC/대소문자 정규화 후 공백·문장부호를 제외한 글자 편집거리 합계 ÷ 정답 글자 합계. 침묵과 생성한 잡음에서는 CER 대신 글자·숫자가 있는 거짓 전사 파일과 구간을 셌다. 발화 파일에서 양쪽 모두 연속 3글자 이상 삽입은 0건이었지만, 짧은 삽입·대체 오류가 존재하며 이것은 의미상 환각 0건을 뜻하지 않는다.

## 결과

전체 47파일, 오디오 494.68초, 각 엔진 1회. 파일 열기부터 사이드카 쓰기까지의 시간 합계이며, 이 표의 행별 시간에는 프로세스 시작·모델 로드가 없다.

| 조건 | 파일 / 정답 글자 | CER Whisper | CER TinyASR | 시간 Whisper → TinyASR |
| --- | ---: | ---: | ---: | ---: |
| 조용한 읽기 | 12 / 362 | 11.88% | 4.97% | 66.79 → 10.70초 |
| 8 kHz 전화 모사 | 12 / 362 | 11.60% | 5.52% | 62.99 → 10.70초 |
| 잡음 섞은 읽기 | 12 / 362 | 22.38% | 10.50% | 62.53 → 11.01초 |
| 2인 역할 대화 | 3 / 280 | 5.36% | 2.86% | 31.46 → 6.78초 |
| 2인 역할 대화 + 전화 모사 | 3 / 280 | 6.79% | 2.86% | 29.79 → 5.47초 |
| 무음 | 2 / 0 | — | — | 12.64 → 1.24초 |
| 잡음만 | 3 / 0 | — | — | 11.17 → 1.44초 |

- 처리 실패: 각 0/47, 파일별 SHA-256 일치. 무음 거짓 전사: 각 0/2. 잡음 거짓 전사: Whisper 1/3 파일, 1구간(갈색 잡음에서 “감사합니다. 구독과 좋아요 부탁드려요.”), TinyASR 0/3, 0구간. Whisper는 2파일에서 원본 길이를 0.07초 넘는 구간을 반환했고 TinyASR은 0파일이었다.
- 전체 실행 시간 / 최대 RSS (macOS `/usr/bin/time -l`): Whisper **286.50초 / 1,724.77 MiB**, TinyASR **48.19초 / 251.67 MiB**. 추론 어댑터 안에서 소비한 벽시계 시간은 각각 263.82초 / 35.15초, 프로세스 CPU 시간은 248.64초 / 55.13초였다. Whisper 쪽 시간 차이의 대부분이 FFmpeg나 파일 저장이 아니라 추론 호출 안에서 발생했다. TinyASR 시간에는 C API에 넘길 PCM 변환도 포함되어 있다. 심볼별 샘플링은 권한 제한으로 확보하지 못했다.
- 일곱 파일 108.04초를 같은 조건에서 각 5회 교차 실행: Whisper **62.66초**(51.36–98.70), 최대 RSS **1,666.08 MiB**(1,472.80–1,701.14), TinyASR **8.96초**(7.19–12.30), 최대 RSS **184.72 MiB**(179.45–189.98). 두 엔진 모두 반복마다 같은 문자를 반환했다. shared Mac 시작 시 1분 load average가 29.60–100.07로 크게 달라 절대 시간은 이 장비·부하에 한정한다. 반복 범위는 겹치지 않았다.
- 평가용 TinyASR 실행 라이브러리는 1,120,704바이트, 압축 한국어+VAD 모델은 39,708,507바이트. Whisper `small.pt`는 483,617,219바이트, 별도 torch 런타임이 필요했다. 이는 파일 크기 비교다. 제품용 설치 경로의 검증은 사용 안내에 별도 기록한다.
- 합치기 전 검토에서 완성된 실행 파일로 같은 47파일의 TinyASR CER을 다시 재어 같은 값을 얻었다. 따로 합성 음성(맥 `say`) 네 문장을 62분으로 이어 붙인 시험에서는 한 목소리의 문장이 자주 통째로 빠졌다. CER 표만으로는 이런 누락이 드러나지 않아, 말소리가 들리는데 글이 없는 곳을 표시하게 했다.
- 가장 약한 근거: 실제 회선·휴대폰 코덱·겹말·사투리·현장 녹음 미측정, 무음·잡음 대조군 5개, 한국어 읽기 원본 12개뿐이다. FLEURS가 양쪽 학습·튜닝으로부터 독립인지 확인하지 못했다. 소리와 원본 시간을 대조하기 전에는 어느 엔진의 글도 증거 인용에 쓰지 않는다.

## 재현

평가 스크립트와 원시 수치는 전달한 로컬 측정 자료에 있다. 녹음·모델은 그 자료나 Git에 포함하지 않는다. 이전 Rapid 커밋 `a302d8dfed7775b66a4df17ab42437fa98c6789f`의 작업 폴더에서 아래를 실행한다. `replay-inputs.sh`만 공개 음원·모델을 내려받는다.

```sh
bash "$EVAL/replay-inputs.sh"
RAPIDTRIAGE_NO_BROWSER=1 bash "$EVAL/run.sh" full
RAPIDTRIAGE_NO_BROWSER=1 bash "$EVAL/run.sh" repeats
"$EVAL/whisper/bin/python" "$EVAL/score.py" full
"$EVAL/whisper/bin/python" "$EVAL/score.py" speed
```

TinyASR 모델 출처: [TinyASR](https://github.com/dkaraush/tinyasr), Apache-2.0. 저자는 주요 학습 자료로 [ESPnet YODAS v3](https://huggingface.co/datasets/espnet/yodas3)를 명시한다. 원 음원은 [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/), 개별 출처는 YODAS 데이터셋 카드를 참조. VAD는 [Silero VAD](https://github.com/snakers4/silero-vad), MIT.
