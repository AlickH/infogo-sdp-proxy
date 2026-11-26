import Foundation

private var passed = 0
private var failed = 0

private func check(_ cond: Bool, _ msg: String) {
    if cond {
        passed += 1
    } else {
        failed += 1
        fputs("FAIL: \(msg)\n", stderr)
    }
}

@main
struct ICloudProfileSyncSelfTest {
    static func main() {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("flame-icloud-selftest-\(UUID().uuidString)", isDirectory: true)
        try? fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        let surgeText = """
        [General]
        skip-proxy = 127.0.0.1

        [Proxy]
        HK = ss, hk.example.com, 443, encrypt-method=aes-128-gcm, password=super-secret-pass

        [MITM]
        ca-passphrase = my-ca-secret
        ca-p12 = MIIKFAKECERTDATA==

        [Rule]
        FINAL,DIRECT
        """

        let yamlText = """
        proxies:
          - name: JP
            type: trojan
            server: jp.example.com
            port: 443
            password: yaml-secret-password
        rules:
          - MATCH,DIRECT
        """

        // 1. 扩展名与安全文件名
        check(ICloudProfileSyncEngine.fileExtension(for: surgeText) == "conf", "Surge 配置应使用 .conf 扩展名")
        check(ICloudProfileSyncEngine.fileExtension(for: yamlText) == "yaml", "YAML 配置应使用 .yaml 扩展名")
        check(ICloudProfileSyncEngine.safeBaseName("..工作/配置:1", fallbackID: "work") == "工作-配置-1", "危险字符与前导点应被清理")
        check(ICloudProfileSyncEngine.safeBaseName("...", fallbackID: "fallback-id") == "fallback-id", "全点名称应回落到 id")

        // 2. 推送 Surge 配置（保留完整密码与证书，不脱敏）
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let e1 = ProfileEntry(id: "home", name: "家庭 Surge", mode: .text, url: "", updatedAt: t0)
        let ok1 = ICloudProfileSyncEngine.writeProfile(entry: e1, text: surgeText, in: tmp)
        check(ok1, "writeProfile Surge 应成功")
        let surgeFile = tmp.appendingPathComponent("家庭 Surge.conf")
        check(fm.fileExists(atPath: surgeFile.path), "应生成可读的 家庭 Surge.conf")
        let readBack = try? String(contentsOf: surgeFile, encoding: .utf8)
        check(readBack == surgeText, "云端文件应完整保留原文（含 password 与 ca-p12）")

        // 3. 重命名推送应清理旧文件
        let t1 = t0.addingTimeInterval(10)
        let e1Renamed = ProfileEntry(id: "home", name: "主力配置", mode: .text, url: "", updatedAt: t1)
        let okRename = ICloudProfileSyncEngine.writeProfile(entry: e1Renamed, text: surgeText, in: tmp)
        check(okRename, "重命名后 writeProfile 应成功")
        check(!fm.fileExists(atPath: surgeFile.path), "重命名后旧文件应被清理")
        check(fm.fileExists(atPath: tmp.appendingPathComponent("主力配置.conf").path), "新文件名 主力配置.conf 应存在")

        // 4. 同名冲突自动加 -id 后缀
        let eDup = ProfileEntry(id: "backup", name: "主力配置", mode: .text, url: "", updatedAt: t1)
        _ = ICloudProfileSyncEngine.writeProfile(entry: eDup, text: surgeText, in: tmp)
        check(fm.fileExists(atPath: tmp.appendingPathComponent("主力配置-backup.conf").path), "同名不同 id 应追加 -id 避免覆盖")

        // 5. 外部在 Finder 直接放入新的 .conf 文件 -> 应被自动发现并拉取
        let droppedURL = tmp.appendingPathComponent("Office.conf")
        let droppedText = "[Rule]\nDOMAIN-SUFFIX,corp.local,DIRECT\nFINAL,DIRECT\n"
        try? droppedText.write(to: droppedURL, atomically: true, encoding: .utf8)
        let t2 = t1.addingTimeInterval(20)
        try? fm.setAttributes([.modificationDate: t2], ofItemAtPath: droppedURL.path)

        // 6. 外部编辑器修改了已同步的 主力配置.conf -> mtime 更新应触发拉取
        let editedSurge = surgeText + "\n# edited on another Mac\n"
        let mainURL = tmp.appendingPathComponent("主力配置.conf")
        try? editedSurge.write(to: mainURL, atomically: true, encoding: .utf8)
        try? fm.setAttributes([.modificationDate: t2], ofItemAtPath: mainURL.path)

        // 7. 本地新增一份 YAML 档案（云端还没有）-> 应计划推送
        let eLocalNew = ProfileEntry(id: "work-yaml", name: "公司 YAML", mode: .text, url: "", updatedAt: t2)

        let localEntries = [e1Renamed, eDup, eLocalNew]
        let localContents: [String: String] = [
            "home": surgeText,
            "backup": surgeText,
            "work-yaml": yamlText,
        ]
        let plan = ICloudProfileSyncEngine.reconcile(
            localEntries: localEntries,
            readLocal: { localContents[$0] },
            documentsURL: tmp
        )

        check(plan.toPull.contains(where: { $0.id == "home" && $0.content == editedSurge }),
              "云端较新的 主力配置.conf 应进入 toPull")
        check(plan.toPull.contains(where: { $0.name == "Office" && $0.isNewFromFolder && $0.content == droppedText }),
              "用户直接拖入 Finder 的 Office.conf 应自动发现并进入 toPull")
        check(!plan.toPull.contains(where: { $0.id == "backup" }),
              "内容一致的 backup 不应重复拉取")
        check(plan.toPush.count == 1 && plan.toPush.first?.entry.id == "work-yaml",
              "本地新增的 work-yaml 应进入 toPush")

        // 8. 推送 work-yaml 并验证后缀为 .yaml
        if let item = plan.toPush.first {
            _ = ICloudProfileSyncEngine.writeProfile(entry: item.entry, text: item.text, in: tmp)
        }
        check(fm.fileExists(atPath: tmp.appendingPathComponent("公司 YAML.yaml").path),
              "YAML 配置推送后应生成 公司 YAML.yaml")

        // 9. 删除档案应同步删除云端文件与索引记录
        ICloudProfileSyncEngine.deleteProfile(id: "backup", name: "主力配置", in: tmp)
        check(!fm.fileExists(atPath: tmp.appendingPathComponent("主力配置-backup.conf").path),
              "deleteProfile 应删除对应云端文件")
        let idxAfterDel = ICloudProfileSyncEngine.loadIndex(in: tmp)
        check(idxAfterDel.records["backup"] == nil, "deleteProfile 应移除索引记录")
        check(idxAfterDel.records["home"] != nil, "其它记录不应受删除影响")

        print("iCloudProfileSyncSelfTest: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
