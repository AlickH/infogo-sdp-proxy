#!/usr/bin/env python3
"""往 MITM 抓包根目录写一个假会话，供 UI 冒烟测试渲染真实数据行。

目录格式与 `CaptureRecorder` 落盘的一致（见 ne/Capture/CaptureReader.swift）：
  <session>/meta.json
  <session>/NNNNNNNN.json
  <session>/headers/<key>.json
  <session>/bodies/<key>.bin
"""

import datetime
import json
import os
import sys


def main() -> None:
    session = sys.argv[1]
    os.makedirs(os.path.join(session, "headers"), exist_ok=True)
    os.makedirs(os.path.join(session, "bodies"), exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    meta = {
        "name": os.path.basename(session),
        "startedAt": now,
        "endedAt": now,
        "endReason": "stopped",
        "requestCount": 2,
        "bytes": 2048,
        "filteredCount": 3,
    }
    with open(os.path.join(session, "meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, ensure_ascii=False, indent=2)

    headers = {
        "request": [
            {"name": "Host", "value": "mitm-ui.example.org"},
            {"name": "User-Agent", "value": "curl/8.7.1 (ui-smoke)"},
            {"name": "Cookie", "value": "***"},
        ],
        "response": [
            {"name": "Content-Type", "value": "text/plain; charset=utf-8"},
            {"name": "X-Mitm-E2E", "value": "1"},
        ],
        "redactedNames": ["cookie"],
    }
    with open(os.path.join(session, "headers", "uiheaders1.json"), "w",
              encoding="utf-8") as handle:
        json.dump(headers, handle, ensure_ascii=False, indent=2)

    body = "UI-SMOKE-RESPONSE-BODY"
    with open(os.path.join(session, "bodies", "uibody1.bin"), "w",
              encoding="utf-8") as handle:
        handle.write(body)

    records = [
        {
            "sequence": 1,
            "method": "GET",
            "scheme": "https",
            "host": "mitm-ui.example.org",
            "port": 443,
            "path": "/hello",
            "startedAt": now,
            "bytesUp": 180,
            "bytesDown": 420,
            "userAgent": "curl/8.7.1 (ui-smoke)",
            "status": 200,
            "contentType": "text/plain",
            "contentLength": len(body),
            "chunked": False,
            "durationMs": 21,
            "ttfbMs": 8,
            "notes": ["header-rewrite:reqh1"],
            "headersKey": "uiheaders1",
            "headers": {"requestCount": 3, "responseCount": 2,
                        "redactedNames": ["cookie"]},
            "responseBody": {
                "key": "uibody1", "size": len(body), "originalSize": len(body),
                "truncated": False, "isText": True,
                "contentType": "text/plain", "contentEncoding": None,
            },
        },
        {
            "sequence": 2,
            "method": "POST",
            "scheme": "https",
            "host": "mitm-ui.example.org",
            "port": 443,
            "path": "/echo",
            "startedAt": now,
            "bytesUp": 1024,
            "bytesDown": 96,
            "status": 403,
            "chunked": False,
            "durationMs": 3,
            "rule": "URL-REGEX,^https://mitm-ui\\.example\\.org/echo$,REJECT",
            "error": "blocked by rule",
        },
    ]
    for index, record in enumerate(records, start=1):
        path = os.path.join(session, "%08d.json" % index)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False, indent=2)

    print(session)


if __name__ == "__main__":
    main()
