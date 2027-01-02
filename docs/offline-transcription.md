# 오프라인 한국어 받아쓰기

**준비:** 소리를 읽는 FFmpeg가 필요합니다. 묶음에는 들어 있지 않습니다. Windows에서는 명령 창에 `winget install Gyan.FFmpeg`를 입력한 뒤 Rapid를 다시 시작합니다. 인터넷이 없는 PC에는 `ffmpeg.exe`를 복사하고 그 폴더를 PATH에 넣습니다.

1. Rapid의 파일 검토에서 통화 녹음, 음성 메모 또는 영상을 열고 **받아쓰기**를 펼칩니다. 영상은 첫 번째 오디오 트랙을 사용합니다.
2. TinyASR 실행 파일이 있고 한국어 모델이 없으면 **한국어 모델 받기**를 누릅니다. 이 동작만 인터넷을 사용합니다. 고정한 배포처에서 모델과 음성 감지 모델을 받고, 압축본과 풀어 낸 파일의 크기 및 SHA-256을 확인합니다. 녹음이나 전사 내용은 보내지 않습니다. 인터넷이 없는 PC에는 모델을 받은 다른 PC의 모델 폴더(아래 캐시 위치)를 그대로 복사하면 됩니다. 해시가 맞아야 씁니다.
3. **한국어 → 받아쓰기 시작**을 누릅니다. 어디까지 적었는지 보이고, **받아쓰기 멈추기**로 그만둘 수 있습니다(Whisper는 글을 적기 시작한 뒤에는 그 파일을 끝낸 다음 멈추고 결과를 버립니다). 다른 파일을 보고 돌아와도 이어서 보입니다. 한 번에 한 파일만 받아씁니다. **받아쓰기 검색**으로 구간을 찾고, 시각을 선택하면 플레이어가 재생을 시작하지 않고 해당 구간으로 이동합니다. 뷰어에서 재생하지 못하는 코덱·큰 파일은 원본 플레이어에서 같은 시각을 확인합니다.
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

Windows PowerShell에서는 먼저 `$env:RAPIDTRIAGE_NO_BROWSER = '1'`을 지정하고, 위 명령에서 유닉스 환경변수 접두사를 뺍니다. 빌더는 고정 리비전에서 코드만 가져와 의존성 다운로드 없이 TinyASR을 실행 파일 하나(`rapid-tinyasr` 또는 `rapid-tinyasr.exe`)에 정적으로 연결합니다. 릴리스용 CI(`native-wheels`)도 같은 방법으로 넣습니다. 실행 파일과 Apache-2.0 라이선스만 wheel에 추가되고 모델은 제외됩니다. 기존 Windows ZIP 빌더를 쓴다면 같은 Python 3.12 Windows x64에서 기존 네이티브 엔진도 빌드한 다음, 함께 포함한 wheel을 `python scripts/build-windows-bundle.py --wheel <wheel>`에 넣습니다.

- 조사 PC에서는 해당 wheel과 PATH의 FFmpeg가 필요합니다. TinyASR 경로에는 Rust, Torch, Whisper가 필요하지 않습니다. 한국어+VAD 압축 다운로드 합계는 39,708,507바이트입니다. 캐시는 Windows의 `%LOCALAPPDATA%\rapidtriage\tinyasr-v10`, 그 외에는 `$XDG_CACHE_HOME/rapidtriage/tinyasr-v10`(미설정 시 `~/.cache/rapidtriage/tinyasr-v10`)입니다. 운영자가 `RAPIDTRIAGE_TINYASR_MODEL_DIR`로 별도 위치를 지정할 수 있지만 모델 다운로드 경로는 증거 폴더 밖이어야 합니다.

## 검토 한계

- TinyASR은 한국어 선택에 사용합니다. 화자 분리, 겹치는 말, 발화별 언어 전환은 지원하지 않습니다. 자동 모드는 Whisper가 파일 전체의 대표 언어를 고릅니다. 실제 영어·한국어 혼합 검증에서도 영어 안내 중 일부가 한국어로 적혔습니다.
- **틀린 말은 따로 표시되지 않습니다.** 시험에서 “못 받았습니다”가 “못 찾았습니다”로, 금액이 엉뚱한 말로 적힌 적이 있습니다.
- **TinyASR은 문장을 통째로 빠뜨릴 때가 있습니다.** 말소리가 1.5초 넘게 들리는데 적은 글이 없으면 그 시각에 **말소리가 있지만 적지 못함**이라고 표시합니다. 더 짧은 말, 음성 감지도 놓친 작은 소리, Whisper가 빠뜨린 말은 표시되지 않습니다.
-  **신뢰도 낮음**은 Whisper가 스스로 준 점수가 낮거나 시각이 원본 길이를 넘은 구간이고, 보정된 정확도가 아닙니다. TinyASR은 그런 점수를 주지 않습니다. 인식 결과가 비어 있어도 실제 무음을 증명하지 않습니다.
- 손상되거나 끝이 잘린 파일은 읽히는 부분만 받아 적고, 화면과 보고서에 그 사실을 적습니다. 손상된 곳 뒤의 시각은 어긋날 수 있습니다.
- 압축 파일 안의 녹음은 먼저 꺼내야 합니다. 파일 형식을 알 수 없는 확장자(예: `.amr`)는 지원하지 않습니다.
- TinyASR은 오디오를 작은 조각으로 받아 처리하므로 전체 PCM 임시 파일이 필요하지 않습니다. 결과 JSON과 모델에는 디스크 여유가 필요합니다. Whisper 경로에는 별도의 임시 PCM 파일이 필요합니다.
- [공개 한국어 음성 비교](validation/tinyasr-ko-evaluation.md)는 실제 전화 회선이 아니라 8 kHz 필터와 G.711 μ-law 모사입니다. 짧은 발화와 대본 대화의 결과이며, 실제 사건의 품질·정확도·화자 신원은 입증하지 않습니다. 보고서에 인용하기 전 원본에서 말과 시각을 같이 확인하세요.

## 제3자 라이선스와 출처

| 항목 | 라이선스·출처 | 범위 |
| --- | --- | --- |
| TinyASR 및 한국어 모델 | [dkaraush/tinyasr, Apache-2.0](https://github.com/dkaraush/tinyasr/blob/82df8aaa266baacd80f54f80459028dd24e55b31/LICENSE) | 실행 파일 배포본에 라이선스 동봉, 모델은 선택 다운로드 |
| Silero VAD | [snakers4/silero-vad, MIT](https://github.com/snakers4/silero-vad/blob/master/LICENSE) | TinyASR이 사용하는 음성 감지 모델, [MIT 고지](../rapidtriage/licenses/silero-vad.txt)는 wheel에 포함 |
| YODAS v3 | [ESPnet YODAS v3](https://huggingface.co/datasets/espnet/yodas3), 주 학습 음원 [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). 개별 저작자·원출처는 데이터셋 카드를 참조 | TinyASR 저자의 학습 자료 출처. 음원 재배포 없음 |
| Whisper 및 small 가중치 | [OpenAI Whisper, MIT](https://github.com/openai/whisper#license) | 기존 선택 설치·대체 경로, 새 wheel에 포함하지 않음 |
| FFmpeg | [FFmpeg 라이선스 안내](https://ffmpeg.org/legal.html), 설치 빌드에 따라 LGPL/GPL 등 다름 | 조사 PC에 별도 설치 |
| 평가용 음성 | [Google FLEURS, CC BY 4.0](https://huggingface.co/datasets/google/fleurs), [미 국무부 FSI 원판, 미국 퍼블릭 도메인](https://www.fsi-language-courses.org/fsi-korean-basic-course-original/) | 전화·잡음 변환 등의 변경 사항은 비교 기록 참조. 녹음은 Git에 포함하지 않음 |
