#!/usr/bin/env python3
"""检查 Flame.xcodeproj/project.pbxproj 与 project.yml 是否一致（只读）。

为什么需要它：pbxproj 是 gitignore 的生成物、由人手工维护，而 project.yml 是
唯一可重建的描述。两者一旦脱节，表现为「project.yml 里有、工程里没有，编译
却说找不到类型」——2026-11 真发生过两次：一次是两个任务并发登记撞了 UUID，
后写的覆盖了先写的；一次是并发改写把已登记的条目整段冲掉。

检查项：
  1. 重复对象定义（同一 24 位 ID 定义两次）——会静默覆盖
  2. PBXFileReference 解析出的真实路径在磁盘上不存在
  3. project.yml 里某 target 的源文件没有进入该 target 的 Sources 阶段
  4. pbxproj 里的源码文件不在 project.yml（漂移）
  5. 同一路径被登记两次
  6. 只进工程、没进任何 Sources 阶段的源码文件

用法：
  scripts/check-pbxproj.py                       # 检查默认路径
  scripts/check-pbxproj.py --project X --spec Y
  scripts/check-pbxproj.py --uuid "file:ne/HTTP/HTTP1Head.swift"
      # 打印按「角色:路径」派生的确定性 UUID，手工登记时用它避免撞号

退出码：0 = 无错误（可能只有警告）；1 = 有错误；2 = 输入缺失。
"""
import argparse
import hashlib
import os
import re
import sys

OBJECT_START = re.compile(r"^\t\t([0-9A-F]{24})\s*(?:/\* (.*?) \*/)?\s*=\s*\{(.*)$")
HEX24 = re.compile(r"[0-9A-F]{24}")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def parse_objects(text):
    """把 pbxproj 拆成 {id: (comment, body)}。

    pbxproj 不是标准 plist（是 OpenStep 格式），且对象既有单行也有多行形态，
    这里按行扫描：从 `\t\tID ... = {` 开始，直到 `\t\t};`（多行）或同一行内
    出现 `};`（单行）。
    """
    lines = text.split("\n")
    objects = {}
    duplicates = []
    index = 0
    while index < len(lines):
        match = OBJECT_START.match(lines[index])
        if not match:
            index += 1
            continue
        object_id, comment, rest = match.group(1), (match.group(2) or "").strip(), match.group(3)
        body_lines = [rest]
        if "};" not in rest:
            index += 1
            while index < len(lines):
                body_lines.append(lines[index])
                if lines[index].rstrip() == "\t\t};":
                    break
                index += 1
        body = "\n".join(body_lines)
        if object_id in objects:
            duplicates.append((object_id, objects[object_id][0], comment))
        else:
            objects[object_id] = (comment, body)
        index += 1
    return objects, duplicates


def attr(body, key):
    match = re.search(rf"\b{key} = \"?([^\";\n]+)\"?;", body)
    return match.group(1) if match else None


def ref_id(body, key):
    """取单个对象引用。值后面常跟 `/* 注释 */`，不能按属性值字符串解析。"""
    match = re.search(rf"\b{key} = ([0-9A-F]{{24}})", body)
    return match.group(1) if match else None


def id_list(body, key):
    match = re.search(rf"\b{key} = \((.*?)\);", body, re.S)
    return HEX24.findall(match.group(1)) if match else []


def parse_pbxproj(path):
    text = read(path)
    objects, duplicates = parse_objects(text)

    main_group = None
    targets = {}          # target id -> name
    sources_phases = {}   # phase id -> [buildFile ids]
    for object_id, (comment, body) in objects.items():
        isa = attr(body, "isa")
        if isa == "PBXProject":
            main_group = ref_id(body, "mainGroup")
        elif isa == "PBXNativeTarget":
            targets[object_id] = comment
        elif isa == "PBXSourcesBuildPhase":
            sources_phases[object_id] = id_list(body, "files")

    # 走 group 树，把每个文件引用解析成相对工程根的路径
    full_paths = {}

    def walk(group_id, prefix):
        entry = objects.get(group_id)
        if not entry:
            return
        body = entry[1]
        isa = attr(body, "isa")
        if isa == "PBXGroup":
            segment = attr(body, "path") or attr(body, "name") or ""
            next_prefix = f"{prefix}/{segment}" if segment and prefix else (segment or prefix)
            for child in id_list(body, "children"):
                walk(child, next_prefix)
        elif isa == "PBXFileReference":
            name = attr(body, "path") or attr(body, "name") or entry[0]
            full_paths[group_id] = f"{prefix}/{name}" if prefix else name

    if main_group:
        walk(main_group, "")

    build_file_to_ref = {}
    for object_id, (comment, body) in objects.items():
        if attr(body, "isa") == "PBXBuildFile":
            ref = ref_id(body, "fileRef")
            if ref:
                build_file_to_ref[object_id] = ref

    # target -> {buildFile ids}
    target_sources = {}
    for target_id, name in targets.items():
        body = objects[target_id][1]
        files = set()
        for phase in id_list(body, "buildPhases"):
            files.update(sources_phases.get(phase, []))
        target_sources[name] = files

    return {
        "objects": objects,
        "duplicates": duplicates,
        "full_paths": full_paths,
        "build_file_to_ref": build_file_to_ref,
        "target_sources": target_sources,
    }


COMPILED_SUFFIXES = (".swift", ".mm", ".m", ".c", ".cpp")


def is_compiled(path):
    return path.endswith(COMPILED_SUFFIXES)

def parse_project_yml(path):
    """返回 {target: [源文件路径]}（只取 sources: 下的 - path: 条目）。"""
    lines = read(path).split("\n")
    targets = {}
    current_target = None
    in_sources = False
    for line in lines:
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 2 and stripped.endswith(":") and not stripped.startswith("-"):
            current_target = stripped[:-1].strip()
            in_sources = False
            continue
        if current_target and indent == 4 and stripped == "sources:":
            in_sources = True
            targets.setdefault(current_target, [])
            continue
        if in_sources:
            if indent <= 4:
                in_sources = False
                continue
            match = re.match(r'-\s*path:\s*"?([^"]+)"?$', stripped)
            if match:
                targets[current_target].append(match.group(1))
    return targets


def main():
    parser = argparse.ArgumentParser(description="检查 pbxproj 与 project.yml 一致性")
    parser.add_argument("--project", default="Flame.xcodeproj/project.pbxproj")
    parser.add_argument("--spec", default="project.yml")
    parser.add_argument("--uuid", action="append", default=[],
                        help="打印 角色:路径 的确定性 UUID，可重复")
    args = parser.parse_args()

    if args.uuid:
        for item in args.uuid:
            print(f"{item}  ->  {stable_uuid(item)}")
        return 0

    if not os.path.exists(args.project) or not os.path.exists(args.spec):
        print(f"缺少输入：{args.project} 或 {args.spec}", file=sys.stderr)
        return 2

    root = os.path.dirname(os.path.abspath(args.spec))
    parsed = parse_pbxproj(args.project)
    spec_targets = parse_project_yml(args.spec)
    objects = parsed["objects"]
    full_paths = parsed["full_paths"]
    build_file_to_ref = parsed["build_file_to_ref"]
    target_sources = parsed["target_sources"]

    errors = []
    warnings = []

    # 1. 重复定义
    for object_id, first, second in parsed["duplicates"]:
        errors.append(f"重复对象 ID {object_id}：「{first}」与「{second}」")

    # 2. 文件不存在。产物（Products/*.app）本来就不在源码树里，跳过。
    for ref_id, path in full_paths.items():
        if path.startswith(("/", "..", "Products/")):
            continue
        if path.endswith((".app", ".appex", ".framework", ".xctest", ".bundle")):
            continue
        if not os.path.exists(os.path.join(root, path)):
            errors.append(f"文件引用 {ref_id} 指向不存在的文件：{path}")

    # 3-4. project.yml 与 pbxproj 双向对照
    pbx_paths = set(full_paths.values())
    spec_paths = set()
    for target, sources in spec_targets.items():
        spec_paths.update(sources)
        in_target = {full_paths.get(build_file_to_ref.get(phase_file, ""), "")
                     for phase_file in target_sources.get(target, set())}
        for path in sources:
            if path not in pbx_paths:
                errors.append(f"{target} 的源文件未登记进 pbxproj：{path}")
            elif is_compiled(path) and path not in in_target:
                errors.append(f"{target} 的源文件未进入该 target 的 Sources 阶段：{path}")

    for path in sorted(pbx_paths):
        if not path.endswith(COMPILED_SUFFIXES + (".h",)):
            continue
        if path not in spec_paths:
            warnings.append(f"pbxproj 中有源码文件不在 project.yml：{path}")

    # 5. 同一路径重复登记
    seen = {}
    for ref_id, path in full_paths.items():
        if path in seen:
            warnings.append(f"同一路径重复登记：{path}（{seen[path]} 与 {ref_id}）")
        else:
            seen[path] = ref_id

    # 6. 只进工程、没进任何 Sources 阶段
    referenced = set(build_file_to_ref.values())
    for ref_id, path in full_paths.items():
        if not is_compiled(path):
            continue
        if ref_id not in referenced:
            warnings.append(f"只进工程未进编译（缺 PBXBuildFile）：{path}")

    for line in warnings:
        print(f"WARN  {line}")
    for line in errors:
        print(f"ERROR {line}")
    print(f"\n对象 {len(objects)} 个，文件引用 {len(full_paths)} 个，"
          f"构建文件 {len(build_file_to_ref)} 个；错误 {len(errors)}，警告 {len(warnings)}")
    return 1 if errors else 0


def stable_uuid(key):
    """按「角色:路径」派生 24 位十六进制 ID。

    手工登记 pbxproj 最容易出的错是两个人用了同一个随机 ID，后写的把先写的
    覆盖掉。改成按路径确定之后，同一文件永远得到同一 ID：重复登记会表现为
    「同一 ID 出现两次」，脚本能直接报出来，而不是静默覆盖。
    """
    return hashlib.md5(key.encode("utf-8")).hexdigest().upper()[:24]


if __name__ == "__main__":
    sys.exit(main())
