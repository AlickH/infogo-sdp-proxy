#!/usr/bin/env python3
"""把源文件登记进 Flame.xcodeproj/project.pbxproj（手工登记流程的辅助脚本）。

pbxproj 是 gitignore 的生成物、由人手工维护，而 project.yml 是唯一可重建的
描述。这个脚本按固定规则补四类条目：

  1. PBXBuildFile           （文件参与编译的记录）
  2. PBXFileReference       （工程里的文件引用）
  3. 所属 PBXGroup 的 children
  4. 目标 PBXSourcesBuildPhase 的 files

UUID 由「角色:相对路径」用 MD5 派生（`--uuid` 与 check-pbxproj.py 同一算法），
所以：同一文件永远得到同一 ID；如果两个任务各登记一次，结果是「同一 ID 出现
两次」——check-pbxproj.py 能直接报出来，而不是后写的静默覆盖先写的。

用法：
  scripts/register-pbxproj.py ne/MITM/MITMInterceptor.swift [更多文件…]
  scripts/register-pbxproj.py --target SDPNE --dry-run ne/.../A.swift
  scripts/register-pbxproj.py --uuid "file:ne/HTTP/HTTP1Head.swift"

登记完必须：
  1. scripts/check-pbxproj.py    # 0 错误
  2. xcodebuild 构建两个 target
"""
import argparse
import hashlib
import os
import re
import sys

OBJECT_START = re.compile(r"^\t\t([0-9A-F]{24})\s*(?:/\* (.*?) \*/)?\s*=\s*\{(.*)$")
HEX24 = re.compile(r"[0-9A-F]{24}")


def stable_uuid(key):
    return hashlib.md5(key.encode("utf-8")).hexdigest().upper()[:24]


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def object_blocks(lines):
    """返回 [(起始行, 结束行, id, comment, body_lines)]。"""
    blocks = []
    index = 0
    while index < len(lines):
        match = OBJECT_START.match(lines[index])
        if not match:
            index += 1
            continue
        start = index
        object_id, comment, rest = match.group(1), (match.group(2) or "").strip(), match.group(3)
        body = [rest]
        if "};" not in rest:
            index += 1
            while index < len(lines):
                body.append(lines[index])
                if lines[index].rstrip() == "\t\t};":
                    break
                index += 1
        blocks.append((start, index, object_id, comment, body))
        index += 1
    return blocks


def attr(body, key):
    for line in body:
        match = re.search(rf"\b{key} = \"?([^\";\n]+)\"?;", line)
        if match:
            return match.group(1)
    return None


def id_list(body, key):
    text = "\n".join(body)
    match = re.search(rf"\b{key} = \((.*?)\);", text, re.S)
    return HEX24.findall(match.group(1)) if match else []


def ref_id(body, key):
    match = re.search(rf"\b{key} = ([0-9A-F]{{24}})", "\n".join(body))
    return match.group(1) if match else None


def register(project_path, rel_paths, target, dry_run):
    lines = read(project_path).split("\n")
    blocks = object_blocks(lines)

    # 已有文件引用：按 path 判断幂等
    existing_paths = {}
    for start, end, object_id, comment, body in blocks:
        if attr(body, "isa") == "PBXFileReference":
            path = attr(body, "path") or attr(body, "name") or comment
            existing_paths[path] = object_id

    # 目标 → Sources phase
    target_sources = None
    for start, end, object_id, comment, body in blocks:
        if attr(body, "isa") == "PBXNativeTarget" and comment == target:
            phase_ids = id_list(body, "buildPhases")
            for phase_start, phase_end, phase_id, phase_comment, phase_body in blocks:
                if phase_id in phase_ids and attr(phase_body, "isa") == "PBXSourcesBuildPhase":
                    target_sources = (phase_start, phase_end, phase_id)
                    break
    if target_sources is None:
        print(f"找不到 target {target} 的 Sources 阶段", file=sys.stderr)
        return 2

    # 分组：按父目录名找 PBXGroup（path = 目录名）
    group_by_name = {}
    for start, end, object_id, comment, body in blocks:
        if attr(body, "isa") == "PBXGroup":
            name = attr(body, "path") or attr(body, "name") or comment
            group_by_name.setdefault(name, (start, end, object_id))

    # 该 target 已经编译的 fileRef 集合：同一个文件可以同时属于多个 target，
    # 幂等判断必须按 target 看，不能只看「文件引用是否存在」。
    build_to_fileref = {}
    for start, end, object_id, comment, body in blocks:
        if attr(body, "isa") == "PBXBuildFile":
            ref = ref_id(body, "fileRef")
            if ref:
                build_to_fileref[object_id] = ref
    target_phase_id = target_sources[2]
    target_build_ids = []
    for start, end, object_id, comment, body in blocks:
        if object_id == target_phase_id:
            target_build_ids = id_list(body, "files")
            break
    target_files = {build_to_fileref[build_id]
                    for build_id in target_build_ids if build_id in build_to_fileref}

    insertions = {"build": [], "fileref": [], "group": [], "sources": []}
    skipped = []
    for rel_path in rel_paths:
        filename = os.path.basename(rel_path)
        parent = os.path.basename(os.path.dirname(rel_path))
        file_id = existing_paths.get(filename) or stable_uuid(f"file:{rel_path}")
        if file_id in target_files:
            skipped.append(rel_path)
            continue
        needs_fileref = filename not in existing_paths
        if needs_fileref and parent not in group_by_name:
            print(f"找不到分组 {parent}（文件 {rel_path}）", file=sys.stderr)
            return 2
        build_id = stable_uuid(f"build:{target}:{rel_path}")
        if any(build_id == object_id for _, _, object_id, _, _ in blocks):
            print(f"确定性 UUID 撞号：{build_id} 已存在（{rel_path}）", file=sys.stderr)
            return 2

        insertions["build"].append(
            f"\t\t{build_id} /* {filename} in Sources */ = "
            f"{{isa = PBXBuildFile; fileRef = {file_id} /* {filename} */; }};")
        if needs_fileref:
            insertions["fileref"].append(
                f"\t\t{file_id} /* {filename} */ = {{isa = PBXFileReference; "
                f"lastKnownFileType = sourcecode.swift; path = {filename}; "
                f'sourceTree = "<group>"; }};')
            group_start, _, _ = group_by_name[parent]
            insertions["group"].append(
                (group_start, f"\t\t\t\t{file_id} /* {filename} */,"))
        insertions["sources"].append(
            (target_sources[0], f"\t\t\t\t{build_id} /* {filename} in Sources */,"))

    if skipped:
        print(f"已存在，跳过 {len(skipped)} 个：{skipped}")
    if not insertions["build"]:
        print("没有需要登记的文件")
        return 0
    if dry_run:
        for item in insertions["build"] + insertions["fileref"]:
            print(item)
        print(f"（dry-run：将登记 {len(insertions['build'])} 个文件到 {target}）")
        return 0

    # 从后往前插入，行号不失效
    def insert_after(index, new_lines):
        for offset, text in enumerate(new_lines):
            lines.insert(index + 1 + offset, text)

    def insert_before_section_end(marker, new_lines):
        for index, line in enumerate(lines):
            if line.strip() == marker:
                for offset, text in enumerate(new_lines):
                    lines.insert(index + offset, text)
                return True
        return False

    # children/files 必须插在 `children = (` / `files = (` 之后，不能插在
    # 对象起始行之后——插错位置会拼出非法 pbxproj，Xcode 直接打不开工程。
    def insert_after_marker(block_start, marker, new_lines):
        for index in range(block_start, min(block_start + 40, len(lines))):
            if lines[index].strip().startswith(marker):
                for offset, text in enumerate(new_lines):
                    lines.insert(index + 1 + offset, text)
                return True
        return False

    grouped = {}
    for group_start, text in insertions["group"]:
        grouped.setdefault(group_start, []).append(text)
    for start in sorted(grouped, reverse=True):
        if not insert_after_marker(start, "children = (", grouped[start]):
            print("找不到 children 列表", file=sys.stderr)
            return 2

    sources = insertions["sources"][0]
    if not insert_after_marker(sources[0], "files = (",
                               [text for _, text in insertions["sources"]]):
        print("找不到 files 列表", file=sys.stderr)
        return 2

    insert_before_section_end("/* End PBXBuildFile section */", insertions["build"])
    insert_before_section_end("/* End PBXFileReference section */", insertions["fileref"])

    with open(project_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    print(f"已登记 {len(insertions['build'])} 个文件到 {target}："
          f"{[os.path.basename(p) for p in rel_paths if p not in skipped]}")
    return 0


def main():
    parser = argparse.ArgumentParser(description="登记源文件进 pbxproj")
    parser.add_argument("files", nargs="*", help="相对仓库根的源文件路径")
    parser.add_argument("--project", default="Flame.xcodeproj/project.pbxproj")
    parser.add_argument("--target", default="SDPNE")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--uuid", action="append", default=[],
                        help="只打印确定性 UUID，可重复")
    args = parser.parse_args()

    if args.uuid:
        for item in args.uuid:
            print(f"{item}  ->  {stable_uuid(item)}")
        return 0
    if not args.files:
        parser.print_help()
        return 2
    if not os.path.exists(args.project):
        print(f"缺少 {args.project}", file=sys.stderr)
        return 2
    return register(args.project, args.files, args.target, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
