# 오프라인 한국어 받아쓰기

1. Rapid의 파일 검토에서 통화 녹음, 음성 메모 또는 영상을 열고 **받아쓰기**를 펼칩니다. 영상은 첫 번째 오디오 트랙을 사용합니다.
2. TinyASR 실행 파일이 있고 한국어 모델이 없으면 **한국어 모델 받기**를 누릅니다. 이 동작만 인터넷을 사용합니다. 고정한 배포처에서 모델과 음성 감지 모델을 받고, 압축본과 풀어 낸 파일의 크기 및 SHA-256을 확인합니다. 녹음이나 전사 내용은 보내지 않습니다.
3. **한국어 → 받아쓰기 시작**을 누릅니다. **받아쓰기 검색**으로 구간을 찾고, 시각을 선택하면 플레이어가 재생을 시작하지 않고 해당 구간으로 이동합니다. 뷰어에서 재생하지 못하는 코덱·큰 파일은 원본 플레이어에서 같은 시각을 확인합니다.
4. **받아쓰기 보고서 받기**로 UTF-8 텍스트를 저장합니다. 화면과 보고서의 **기계가 받아 적은 글, 사람이 들어 확인해야 함** 표시는 지우지 마세요. 원본 파일은 읽기만 하며, 완성된 전사 JSON은 작업 출력 폴더의 `machine-transcripts/`에 저장합니다. 전사에는 원본 해시, 엔진·모델 이름과 버전·해시, 언어, UTC 생성 시간, 구간 시작·끝이 들어갑니다.

TinyASR 또는 모델이 없거나 **자동(Whisper)**을 선택하면 로컬에 설치된 Whisper를 사용합니다. 새 검토 경로에서는 Whisper 모델도 자동으로 받지 않습니다. Whisper가 필요하면 분석 전에 `rapidtriage[stt]`를 설치하고 `python -c "import whisper; whisper.load_model('small')"`을 명시적으로 실행해 다국어 small 모델을 준비합니다. 기존 `dashcam-stt` CLI의 동작은 바뀌지 않습니다.

## macOS 및 Windows용 묶음 만들기

- 개발자만 Git과 **해당 플랫폼·아키텍처**의 stable Rust가 필요합니다. Windows는 해당 호스트용 MSVC와 Visual Studio C++ Build Tools를 사용합니다. 먼저 아래와 같이 TinyASR 소스만 명시적으로 준비합니다. 이 단계는 모델을 내려받지 않습니다.

```sh
git clone --filter=blob:none --no-checkout https://github.com/dkaraush/tinyasr tinyasr-source
git -C tinyasr-source sparse-checkout set --no-cone /Cargo.toml /LICENSE /src/
git -C tinyasr-source checkout --detach 82df8aaa266baacd80f54f80459028dd24e55b31
```

- Rapid 작업 폴더에서 실행합니다. `build`와 `hatchling`은 빌드 환경에 미리 설치합니다. 아래 `../tinyasr-source`는 실제 TinyASR 체크아웃 경로로 바꿉니다. 두 단계는 같은 플랫폼에서, macOS 배포 타깃을 따로 지정했다면 같은 `MACOSX_DEPLOYMENT_TARGET`로 실행합니다.

```sh
RAPIDTRIAGE_NO_BROWSER=1 python scripts/build-tinyasr.py --source ../tinyasr-source
python -m build --wheel --no-isolation
```

Windows PowerShell에서는 먼저 `$env:RAPIDTRIAGE_NO_BROWSER = '1'`을 지정하고, 위 명령에서 유닉스 환경변수 접두사를 뺍니다. 빌더는 고정 리비전에서 코드만 가져와 의존성 다운로드 없이 TinyASR을 실행 파일 하나(`rapid-tinyasr` 또는 `rapid-tinyasr.exe`)에 정적으로 연결합니다. 실행 파일과 Apache-2.0 라이선스만 wheel에 추가되고 모델은 제외됩니다. 기존 Windows ZIP 빌더를 쓴다면 같은 Python 3.12 Windows x64에서 기존 네이티브 엔진도 빌드한 다음, 함께 포함한 wheel을 `python scripts/build-windows-bundle.py --wheel <wheel>`에 넣습니다.

- 조사 PC에서는 해당 wheel과 PATH의 FFmpeg가 필요합니다. TinyASR 경로에는 Rust, Torch, Whisper가 필요하지 않습니다. 한국어+VAD 압축 다운로드 합계는 39,708,507바이트입니다. 캐시는 Windows의 `%LOCALAPPDATA%\rapidtriage\tinyasr-v10`, 그 외에는 `$XDG_CACHE_HOME/rapidtriage/tinyasr-v10`(미설정 시 `~/.cache/rapidtriage/tinyasr-v10`)입니다. 운영자가 `RAPIDTRIAGE_TINYASR_MODEL_DIR`로 별도 위치를 지정할 수 있지만 모델 다운로드 경로는 증거 폴더 밖이어야 합니다.

## 검토 한계

- TinyASR은 한국어 선택에 사용합니다. 화자 분리, 겹치는 말, 발화별 언어 전환은 지원하지 않습니다. 자동 모드는 Whisper가 파일 전체의 대표 언어를 고릅니다. 실제 영어·한국어 혼합 검증에서도 영어 안내 중 일부가 한국어로 적혔습니다.
- **신뢰도 낮음**은 재청취 우선순위입니다. TinyASR은 기본 beam 결과가 같은 시점의 greedy 결과와 맞지 않으면 표시합니다. Whisper는 낮은 디코딩 점수, 높은 무음 점수 또는 원본 길이 초과를 표시합니다. 보정된 정확도 점수가 아니며, 표시가 없어도 틀릴 수 있습니다. 인식 결과가 비어 있어도 실제 무음을 증명하지 않습니다.
- TinyASR은 오디오를 작은 조각으로 받아 처리하므로 전체 PCM 임시 파일이 필요하지 않습니다. 결과 JSON과 모델에는 디스크 여유가 필요합니다. Whisper 경로에는 별도의 임시 PCM 파일이 필요합니다.
- [공개 한국어 음성 비교](validation/tinyasr-ko-evaluation.md)는 실제 전화 회선이 아니라 8 kHz 필터와 G.711 μ-law 모사입니다. 짧은 발화와 대본 대화의 결과이며, 실제 사건의 품질·정확도·화자 신원은 입증하지 않습니다. 보고서에 인용하기 전 원본에서 말과 시각을 같이 확인하세요.

## 확인 기록

macOS arm64에서 TinyASR을 포함한 wheel을 만들어 별도 환경에 설치하고 실행 파일·라이선스와 모델 미포함을 확인했습니다. 공개 FLEURS 녹음에서 만든 8 kHz 전화 모사 파일을 네트워크 차단 상태에서 Rapid API로 처리한 뒤, 그 실제 응답을 검토 컴포넌트에 렌더링해 검색·구간 이동을 확인했습니다(jsdom, 브라우저 실행 없음).

```text
기계가 받아 적은 글, 사람이 들어 확인해야 함
00:00:00.480–00:00:05.080 지각은 가까운 쪽이 약 70km, 먼 쪽이 약 100km 두께입니다. · 신뢰도 낮음
```

한글 파일명, 원본 해시 불변, 무음, 깨진 MP4, 영상보다 2초 늦게 시작하는 오디오, 3시간 무음 뒤 발화, 영어·한국어 혼합, 모델 없는 Whisper 대체를 확인했습니다. 디스크 부족은 ENOSPC를 주입해 이전 완성본이 그대로 있고 부분 출력이 없음을 시험했습니다. **Windows 실제 빌드·설치·실행과 브라우저 시각 검증은 하지 않았습니다.**

검증에 쓴 명령입니다. 공개 테스트 입력과 `$EVAL` 준비는 [비교 기록](validation/tinyasr-ko-evaluation.md)을 참조하세요. 마지막 명령 전에 TinyASR 실행 파일을 빌드해 두고 `uv pip install --python "$EVAL/whisper/bin/python" -e . httpx`로 검증 환경에 현재 Rapid를 설치합니다.

```sh
export RAPIDTRIAGE_NO_BROWSER=1
python -m pytest -q tests/test_offline_stt.py tests/test_dashcam_stt.py \
  tests/test_rapidtriage_api_contract.py tests/test_native_engine_scripts.py \
  tests/test_console_feature_map.py tests/test_d16_time.py::ShippedConsoleTests
# build-tinyasr.py의 prepare()로 고정 소스를 준비한 임시 Rust 트리에서 cargo test --offline --locked
(cd frontend && npm run build && npm run gen:feature-map && npm run typecheck && \
  npm test -- src/features/viewer/views/MediaTranscript.test.tsx \
    src/features/viewer/views/MediaView.test.tsx src/features/viewer/views/MediaControls.test.tsx \
    src/features/viewer/views/fallbacks.test.tsx)
flock /tmp/saessak-rapid-suite.lock sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  "$EVAL/whisper/bin/python" "$EVAL/smoke.py" smoke-replay
```

Python 27개, 프런트엔드 31개, Rust 3개 시험 통과. 전체 회귀 시험은 실행하지 않았습니다.

## 제3자 라이선스와 출처

| 항목 | 라이선스·출처 | 범위 |
| --- | --- | --- |
| TinyASR 및 한국어 모델 | [dkaraush/tinyasr, Apache-2.0](https://github.com/dkaraush/tinyasr/blob/82df8aaa266baacd80f54f80459028dd24e55b31/LICENSE) | 실행 파일 배포본에 라이선스 동봉, 모델은 선택 다운로드 |
| Silero VAD | [snakers4/silero-vad, MIT](https://github.com/snakers4/silero-vad/blob/master/LICENSE) | TinyASR이 사용하는 음성 감지 모델, [MIT 고지](../rapidtriage/licenses/silero-vad.txt)는 wheel에 포함 |
| YODAS v3 | [ESPnet YODAS v3](https://huggingface.co/datasets/espnet/yodas3), 주 학습 음원 [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). 개별 저작자·원출처는 데이터셋 카드를 참조 | TinyASR 저자의 학습 자료 출처. 음원 재배포 없음 |
| Whisper 및 small 가중치 | [OpenAI Whisper, MIT](https://github.com/openai/whisper#license) | 기존 선택 설치·대체 경로, 새 wheel에 포함하지 않음 |
| FFmpeg | [FFmpeg 라이선스 안내](https://ffmpeg.org/legal.html), 설치 빌드에 따라 LGPL/GPL 등 다름 | 조사 PC에 별도 설치 |
| 평가용 음성 | [Google FLEURS, CC BY 4.0](https://huggingface.co/datasets/google/fleurs), [미 국무부 FSI 원판, 미국 퍼블릭 도메인](https://www.fsi-language-courses.org/fsi-korean-basic-course-original/) | 전화·잡음 변환 등의 변경 사항은 비교 기록 참조. 녹음은 Git에 포함하지 않음 |
