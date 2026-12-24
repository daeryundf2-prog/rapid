"""Document, archive, sticky-note and local-AI path terms, suffixes and bounds."""

from __future__ import annotations

import re

PROVIDER_NAME = "generic-documents"
PARSER_VERSION = "generic-documents-v5"
STICKY_NOTE_ROW_LIMIT = 5000
STICKY_NOTE_RECOVERY_SCAN_BYTES = 8 * 1024 * 1024
STICKY_NOTE_RECOVERY_LIMIT = 40
LARGE_FILE_HASH_DEFER_BYTES = 64 * 1024 * 1024
NESTED_ZIP_READ_BYTES = 64 * 1024 * 1024
NESTED_ZIP_MAX_DEPTH = 8
DESKTOP_AI_TABLE_LIMIT = 20
DESKTOP_AI_MESSAGE_ROW_LIMIT = 200
DESKTOP_AI_MESSAGE_TABLE_LIMIT = 5
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
URL_RE = re.compile(r"(?i)https?://[^\s\x00\"'<>]{4,300}")
# Matched against the lowercased path with "/" separators and "_" read as a
# space. Data folders per vendor docs: docs/ai-usage-coverage-matrix.md.
LOCAL_LLM_PATH_TERMS = {
    "ollama": "Ollama",
    "lm studio": "LM Studio",
    "lmstudio": "LM Studio",
    "gpt4all": "GPT4All",
    # Jan's data folder only (Windows, macOS, Linux) and the Jan Agent home: a
    # bare "/jan/data/" also matches a user named Jan or a "2024/Jan/data" folder.
    "appdata/roaming/jan/data/": "Jan",
    "application support/jan/data/": "Jan",
    ".local/share/jan/data/": "Jan",
    "/.jan/": "Jan",
    "anythingllm": "AnythingLLM",
    "/msty/": "Msty",
    "ai.backend.go": "AI:GO",
    "/.backend-ai-go/": "AI:GO",
    "/localai/": "LocalAI",
    "open webui": "Open WebUI",
    "open-webui": "Open WebUI",
    "text-generation-webui": "text-generation-webui",
    "koboldcpp": "KoboldCpp",
}
DESKTOP_AI_APP_PATH_TERMS = {
    "chatgpt": "ChatGPT Desktop",
    "openai": "OpenAI/ChatGPT Desktop",
    "copilot": "Microsoft Copilot Desktop",
    "claude": "Claude Desktop",
    "anthropic": "Claude Desktop",
    "gemini": "Gemini Desktop/WebView",
    "perplexity": "Perplexity Desktop/WebView",
}
LOCAL_LLM_MODEL_SUFFIXES = {".gguf", ".ggml", ".bin", ".safetensors"}
# ``.bin`` is far too generic (firmware, caches, VBA projects): it is only a
# model file when the content carries a GGUF / safetensors header.
LOCAL_LLM_MAGIC_REQUIRED_SUFFIXES = {".bin"}
LOCAL_LLM_CONFIG_SUFFIXES = {".json", ".jsonl", ".yaml", ".yml", ".toml", ".log", ".txt", ".sqlite", ".db"}
LOCAL_LLM_PROMPT_SCAN_BYTES = 2 * 1024 * 1024
LOCAL_LLM_PROMPT_ROW_LIMIT = 200
LOCAL_LLM_TEXT_PROMPT_TERMS = (
    "prompt",
    "user:",
    "assistant:",
    "human:",
    "system:",
    "response",
    "completion",
    "conversation",
    "chat",
)
DOCUMENT_METADATA_SUFFIXES = {
    ".docx",
    ".xlsx",
    ".pptx",
    ".docm",
    ".xlsm",
    ".pptm",
    ".odt",
    ".ods",
    ".odp",
    ".doc",
    ".xls",
    ".ppt",
    ".hwp",
    ".hwpx",
    ".pdf",
}
OFFICE_LOCK_SUFFIXES = {
    ".doc",
    ".docx",
    ".docm",
    ".xls",
    ".xlsx",
    ".xlsm",
    ".ppt",
    ".pptx",
    ".pptm",
    ".hwp",
    ".hwpx",
    ".cell",
    ".show",
}
OOXML_VBA_PATHS = {"word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin"}
OOXML_PROPS_PATHS = {"docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"}
ODF_META_PATHS = {"meta.xml"}
DESKTOP_AI_APP_SUFFIXES = {
    ".sqlite",
    ".sqlite3",
    ".db",
    ".json",
    ".log",
    ".ldb",
    ".localstorage",
    ".dat",
    ".txt",
}
DESKTOP_AI_APP_STORAGE_MARKERS = (
    "appdata",
    "application support",
    "containers",
    "packages",
    "local storage",
    "indexeddb",
    "leveldb",
    "session storage",
)
# R5 L3 (재감사 §3 items 9, 18): EGG / ALZ (core.egg_archive) and ISO 9660 (core.iso9660) entry listings.
EXTENDED_ARCHIVE_FORMATS = {".egg": "egg", ".alz": "alz", ".iso": "iso9660"}
ARCHIVE_SUFFIXES = {".zip", ".rar", ".7z", *EXTENDED_ARCHIVE_FORMATS}
ARCHIVE_ENTRY_SAMPLE_LIMIT = 80
ARCHIVE_RISK_ENTRY_LIMIT = 100
ARCHIVE_BOMB_RATIO_THRESHOLD = 100.0
ARCHIVE_BOMB_SIZE_THRESHOLD = 50 * 1024 * 1024
ARCHIVE_EXECUTABLE_SUFFIXES = {
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".exe",
    ".hta",
    ".js",
    ".jse",
    ".lnk",
    ".ps1",
    ".scr",
    ".vbe",
    ".vbs",
    ".wsf",
}
ARCHIVE_NESTED_SUFFIXES = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz"}
