#ifndef FLAME_JS_H
#define FLAME_JS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/// 一个受限的 QuickJS 脚本实例：内存上限 + 每次调用 CPU 时间上限。
typedef struct FlameJS FlameJS;

/// 创建实例并执行脚本源码。失败返回 NULL，`error` 为 malloc 的错误串
/// （调用方用 FlameJSFreeString 释放）。
FlameJS *FlameJSCreate(const char *source, size_t memoryLimit,
                   double timeLimitSeconds, char **error);

/// 调用全局函数 `function`，参数是 JSON 字符串 `json`；返回值是 JSON
/// 字符串（malloc）。失败返回 NULL，`error` 为错误串。
/// 脚本必须返回一个对象（JSON 可序列化）。
char *FlameJSCallJSON(FlameJS *js, const char *function, const char *json,
                    char **error);

void FlameJSFree(FlameJS *js);
void FlameJSFreeString(char *s);

#ifdef __cplusplus
}
#endif

#endif
