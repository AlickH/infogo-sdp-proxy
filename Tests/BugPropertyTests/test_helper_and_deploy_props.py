#!/usr/bin/env python3
"""Property tests for helper/main.c, scripts/deploy*.sh, and menubar/bundle invariants."""

import json
import os
import plistlib
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def test_helper_c_properties() -> None:
    harness = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define main helper_main_unused
#include "helper/main.c"
#undef main

int main(void) {
    char *json = malloc(4 * 1024 * 1024);
    if (!json) return 2;

    // 1. Property test: 100 random upserts + 900s expiry window + valid JSON output
    time_t now = 1700000000;
    int expected_live = 0;
    for (int i = 0; i < 120; i++) {
        int port = 10000 + i;
        int pid = 500 + (i % 50);
        char name[64];
        char path[128];
        snprintf(name, sizeof(name), "proc_%d", i);
        snprintf(path, sizeof(path), "/usr/bin/proc_%d", i);
        time_t ts = (i % 3 == 0) ? (now - HISTORY_SECONDS - 10) : (now - (i % 100));
        if (i % 3 != 0) expected_live++;
        upsert(port, pid, name, path, ts);
    }

    // 2. JSON escaping with quotes, backslashes, newlines, tabs, control chars
    upsert(20001, 9001, "app\"with\\quote\n\t\x01", "/Applications/My \"App\"\\bin/test\nexe", now);

    size_t len = build_json(json, 4 * 1024 * 1024, now);
    json[len] = '\0';
    printf("JSON_OK:%s\n", json);
    printf("EXPECTED_LIVE:%d\n", expected_live + 1);

    // 3. Eviction property test when exceeding MAX_ENTRIES (8192)
    for (int i = 0; i < MAX_ENTRIES + 200; i++) {
        int port = 21000 + i;
        time_t ts = (i % 10 == 0) ? (now - HISTORY_SECONDS - 50) : (now - 10 + (i % 5));
        upsert(port, 1000 + (i % 100), "evict_proc", "/usr/bin/evict_proc", ts);
    }
    size_t len2 = build_json(json, 4 * 1024 * 1024, now);
    json[len2] = '\0';
    printf("ENTRY_COUNT:%d\n", entry_count);
    printf("JSON_EVICT_OK:%s\n", json);
    free(json);
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as tmp:
        c_path = os.path.join(tmp, "harness.c")
        bin_path = os.path.join(tmp, "harness")
        with open(c_path, "w") as f:
            f.write(harness)
        subprocess.run(
            ["clang", "-O2", "-I", ROOT, c_path, "-o", bin_path],
            check=True,
        )
        out = subprocess.check_output([bin_path], text=True)
        lines = out.strip().splitlines()
        assert lines[0].startswith("JSON_OK:")
        payload = json.loads(lines[0][len("JSON_OK:") :])
        expected_live = int(lines[1].split(":")[1])
        assert len(payload["ports"]) == expected_live, (
            f"expected {expected_live} live ports, got {len(payload['ports'])}"
        )
        escaped = payload["ports"]["20001"]
        assert escaped["name"] == "app\"with\\quote\n\t\x01"
        assert escaped["path"] == "/Applications/My \"App\"\\bin/test\nexe"
        entry_count_val = int(lines[2].split(":")[1])
        assert entry_count_val == 8192, f"expected 8192 bounded entries, got {entry_count_val}"
        evict_payload = json.loads(lines[3][len("JSON_EVICT_OK:") :])
        assert str(21000 + 8192 + 199) in evict_payload["ports"], "newest port must survive eviction"
    print("  [PASS] helper_c_upsert_and_900s_expiry_json_valid (120 trials) [4ba58da,cf0f5ab,e079da9]")


def test_deploy_and_menubar_invariants() -> None:
    # 1. LSUIElement = true in assets/SDP-Info.plist (d0906a1)
    plist_path = os.path.join(ROOT, "assets", "SDP-Info.plist")
    with open(plist_path, "rb") as f:
        plist = plistlib.load(f)
    assert plist.get("LSUIElement") is True, "assets/SDP-Info.plist must set LSUIElement = true"
    print("  [PASS] bundle_lsuielement_true_no_dock_icon [d0906a1]")

    # 2. No posix_spawn in macapp/MenuBarMenu.swift (dbadb15)
    mb_path = os.path.join(ROOT, "macapp", "MenuBarMenu.swift")
    with open(mb_path, "r") as f:
        mb = f.read()
    mb_code = "\n".join(line for line in mb.splitlines() if not line.lstrip().startswith("//"))
    assert "posix_spawn" not in mb_code, "MenuBarMenu.swift code must not call posix_spawn"
    assert "open-ui.flag" in mb, "MenuBarMenu.swift must use open-ui.flag"
    print("  [PASS] menubar_no_posix_spawn_uses_nsworkspace_flag [dbadb15,a1d9fc9,bc6b64d]")

    # 3. deploy.sh & deploy-ui.sh mtime backdating > 299s before lsregister -f (9bfbde7, fc83a61, 3b870a0, 4ba58da)
    for script_name in ["deploy.sh", "deploy-ui.sh"]:
        path = os.path.join(ROOT, "scripts", script_name)
        with open(path, "r") as f:
            txt = f.read()
        m_touch = re.search(r"touch\s+-A\s+-00(\d{2})(\d{2})", txt)
        assert m_touch, f"{script_name} missing touch -A -00MMSS"
        back_secs = int(m_touch.group(1)) * 60 + int(m_touch.group(2))
        assert back_secs > 299, f"{script_name} mtime backdate {back_secs}s <= 299s"
        assert "FlameNE.appex" in txt and txt.index("touch -A") < txt.index("$LSREG -f"), (
            f"{script_name} must backdate both app & appex before lsregister -f"
        )
    with open(os.path.join(ROOT, "scripts", "deploy.sh"), "r") as f:
        dsh = f.read()
    assert dsh.index("FlameNE.appex") < dsh.index("$LSREG -r") < dsh.index("killall -9 pkd") < dsh.index('$LSREG -f "$DST"'), (
        "deploy.sh must clean build appex before LS rebuild -> killall pkd -> lsregister -f $DST"
    )
    print("  [PASS] deploy_mtime_backdate_gt_299s_and_ls_pkd_ordering [9bfbde7,3b870a0,fc83a61,4ba58da]")


if __name__ == "__main__":
    print("=== [Helper_and_Deploy_Props] ===")
    test_helper_c_properties()
    test_deploy_and_menubar_invariants()
    print("--- [Helper_and_Deploy_Props] Summary: 4 passed, 0 failed ---")
