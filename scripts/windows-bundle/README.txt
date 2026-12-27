RapidTriage - Windows용 실행 파일 묶음
======================================

Python, 인터넷, 관리자 권한 없이 실행합니다. 64비트 Windows 10 또는 11이 필요합니다.

시작하기
  1. ZIP 파일을 폴더에 모두 압축 해제합니다. ZIP 안에서 바로 실행하면 동작하지 않습니다.
  2. start-rapidtriage.bat를 두 번 누릅니다. 검은 창이 뜨고 잠시 뒤 브라우저가 열립니다.
  3. 끝낼 때는 검은 창을 닫습니다. 분석 중에는 닫지 마세요.
     브라우저만 닫았으면 start-rapidtriage.bat를 다시 누르세요. 켜져 있던 화면이 다시 열립니다.

  자세한 순서는 "처음 쓰는 분께.txt"에 있습니다.

  "Windows의 PC 보호" 또는 "게시자를 확인할 수 없습니다"가 나오면, 압축을 풀기 전에
  ZIP 파일의 속성에서 "차단 해제"를 선택하고 다시 압축 해제하세요. 먼저 받은 ZIP 파일의
  SHA-256 값이 배포처가 알려 준 값과 같은지 확인하세요.

문제가 있을 때
  check-rapidtriage.bat를 두 번 누르면 파일 손상 여부와 실행 환경을 점검합니다.

명령줄
  rapidtriage.bat --version
  rapidtriage.bat sample --run --output-dir D:\연습
  rapidtriage.bat run D:\증거 --mode fraud --read-only --output-dir E:\결과

파일이 저장되는 곳
  이 폴더에는 아무것도 저장하지 않습니다. 읽기 전용 폴더나 USB에서도 실행됩니다.
  실행 목록과 사건 DB   %LOCALAPPDATA%\RapidTriage
  확장 기능과 오류 보고서 %USERPROFILE%\.rapidtriage
  분석 결과          실행할 때 고른 폴더. 고르지 않으면 내 문서의 RapidTriage
  새 버전으로 바꾸거나 이 폴더를 지워도 위 폴더는 그대로 남습니다.

들어 있지 않은 것
  이미지 글자 인식(OCR)은 Tesseract를, DMG와 WIM은 7-Zip을, VMDK와 VHD 같은 가상 디스크는
  qemu-img와 Sleuth Kit을 따로 설치해야 합니다. 나머지 기능은 추가 설치 없이 동작합니다.

구성
  app\                      프로그램(Python, 라이브러리, Rust 엔진)
  docs\                     설명서
  LICENSE.txt               Rapid의 저작권과 사용 조건
  THIRD-PARTY-NOTICES.txt   제3자 소프트웨어 라이선스 고지
  SHA256SUMS                모든 파일의 SHA-256 값
