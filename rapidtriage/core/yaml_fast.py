"""YAML 읽기. libyaml 이 있으면 그것으로, 없으면 순수 파이썬으로.

``yaml.safe_load`` 는 **항상** 순수 파이썬 스캐너를 쓴다. PyYAML 이 libyaml 과 함께
설치돼 있어도 그렇다. 같은 문서를 ``CSafeLoader`` 로 읽으면 결과 객체는 같고 시간만
줄어든다 — 특이사항 카탈로그 23개 파일(286KB) 기준 **1,237ms → 210ms (5.9배)**.

카탈로그는 규칙 평가, 그리드 열, 트리 계열이 모두 읽는 자리라 처리 작업마다 여러 번 지나간다.

``CSafeLoader`` 는 libyaml 이 없는 환경(일부 wheel, 소스 설치)에는 없다. 그럴 때는
``SafeLoader`` 로 떨어진다. 둘 다 ``!!python/object`` 같은 위험한 태그를 거부한다 —
``safe`` 쪽만 쓴다.
"""

from __future__ import annotations

from typing import Any

import yaml

#: libyaml 로더가 있으면 그것, 없으면 순수 파이썬. import 할 때 한 번 정한다.
SAFE_LOADER: type = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
#: 지금 libyaml 을 쓰고 있는지. doctor 와 테스트가 본다.
USING_LIBYAML: bool = SAFE_LOADER is not yaml.SafeLoader


def safe_load(stream: str | bytes) -> Any:
    """``yaml.safe_load`` 와 같은 결과. 가능하면 libyaml 로 읽는다."""
    return yaml.load(stream, Loader=SAFE_LOADER)
