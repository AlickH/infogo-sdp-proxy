#!/usr/bin/env python3
"""Runs isolated crash-witness subprocesses and C helper counterexample witnesses."""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CRASH_BIN = os.path.join(ROOT, "build", "formal-verify", "crash_witnesses")


def test_crash_witnesses() -> None:
    cases = [
        ("CRASH-01", "SubscriptionUserinfo.parse(upload=nan)"),
        ("CRASH-02", "RuleSetIndex.contains() OOB on crafted 55B .idx"),
        ("CRASH-03", "MMDBReader(data:) self-pointer 0x20 0x00 stack overflow"),
        ("CRASH-04", "MITMConfig ConfigValue.int on 1e300"),
        ("CRASH-05", "QUICCubicCongestionControl ACK after 300,000s idle"),
    ]
    for cid, desc in cases:
        try:
            proc = subprocess.run([CRASH_BIN, cid], capture_output=True, timeout=1.5)
            if proc.returncode == 0:
                raise AssertionError(f"{cid} ({desc}) unexpectedly exited 0 (did not crash!)")
            print(f"  [CRASH REPRODUCED] {cid}: {desc} (exit={proc.returncode})")
        except subprocess.TimeoutExpired:
            if cid == "CRASH-03":
                # Under -O tail-call optimization, self-pointer 0x20 0x00 becomes an infinite loop (100% CPU DoS)
                print(f"  [HANG/DOS REPRODUCED] {cid}: {desc} (infinite tail-recursive loop under -O)")
            else:
                raise


def test_helper_c_counterexamples() -> None:
    harness = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define main helper_main_unused
#include "helper/main.c"
#undef main

int main(void) {
    time_t now = 1700000000;
    // Saturate all 8192 slots with already-expired entries
    for (int i = 0; i < MAX_ENTRIES; i++) {
        upsert(10000 + i, 100, "old", "/bin/old", now - HISTORY_SECONDS - 100);
    }
    // Now try to insert a live port 55555 -> permanently dropped!
    upsert(55555, 999, "live", "/bin/live", now);
    int dropped = (find(55555) == NULL);

    // Also test JSON quote corruption
    entry_count = 0;
    upsert(1234, 42, "bad\"name", "/tmp/a\"b", now);
    char buf[1024];
    size_t len = build_json(buf, sizeof(buf), now);
    buf[len] = '\0';
    printf("DROPPED=%d\nJSON=%s\n", dropped, buf);
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as tmp:
        c_path = os.path.join(tmp, "ce_helper.c")
        bin_path = os.path.join(tmp, "ce_helper")
        with open(c_path, "w") as f:
            f.write(harness)
        subprocess.run(["clang", "-O2", "-I", ROOT, c_path, "-o", bin_path], check=True)
        out = subprocess.check_output([bin_path], text=True)
        assert "DROPPED=1" in out, f"expected DROPPED=1, got: {out}"
        assert '"bad"name"' in out, f"expected unescaped quote in JSON, got: {out}"
    print("  [WITNESS OK] C-WITNESS-01: helper/main.c permanently drops live ports after 8192 expired entries")
    print("  [WITNESS OK] C-WITNESS-02: helper/main.c emits invalid JSON on '\"' in process name/path")


if __name__ == "__main__":
    print("=== [Isolated Crash & C Counterexample Witnesses] ===")
    test_crash_witnesses()
    test_helper_c_counterexamples()
    print("--- All isolated crash & C counterexamples REPRODUCED ---")
