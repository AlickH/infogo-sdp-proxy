// 自检可执行文件的最小桥接头：只需要 hev 的 C 入口，避免引入 App 扩展那份
// 包含 ObjC++ 模块的完整 bridge.h。
#include "hev_shim.h"
