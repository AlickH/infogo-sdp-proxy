#include "flame_js.h"
#include "quickjs.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

struct FlameJS {
    JSRuntime *rt;
    JSContext *ctx;
    double deadline;
    double timeLimit;
};

static double flame_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int sdp_interrupt(JSRuntime *rt, void *opaque) {
    (void)rt;
    FlameJS *js = (FlameJS *)opaque;
    return flame_now() > js->deadline;
}

static void sdp_set_error(char **error, const char *message) {
    if (error) { *error = message ? strdup(message) : NULL; }
}

static char *sdp_exception_string(JSContext *ctx) {
    JSValue exc = JS_GetException(ctx);
    size_t len = 0;
    const char *text = JS_ToCStringLen(ctx, &len, exc);
    char *out = text ? strdup(text) : NULL;
    if (text) { JS_FreeCString(ctx, text); }
    JS_FreeValue(ctx, exc);
    return out;
}

FlameJS *FlameJSCreate(const char *source, size_t memoryLimit,
                   double timeLimitSeconds, char **error) {
    if (!source) { sdp_set_error(error, "脚本为空"); return NULL; }
    FlameJS *js = (FlameJS *)calloc(1, sizeof(FlameJS));
    if (!js) { sdp_set_error(error, "内存不足"); return NULL; }
    js->timeLimit = timeLimitSeconds > 0 ? timeLimitSeconds : 0.1;
    js->rt = JS_NewRuntime();
    if (!js->rt) { sdp_set_error(error, "JS_NewRuntime 失败"); free(js); return NULL; }
    if (memoryLimit > 0) { JS_SetMemoryLimit(js->rt, memoryLimit); }
    JS_SetMaxStackSize(js->rt, 1024 * 1024);
    JS_SetInterruptHandler(js->rt, sdp_interrupt, js);
    js->ctx = JS_NewContext(js->rt);
    if (!js->ctx) { sdp_set_error(error, "JS_NewContext 失败"); JS_FreeRuntime(js->rt); free(js); return NULL; }
    js->deadline = flame_now() + js->timeLimit;
    JSValue result = JS_Eval(js->ctx, source, strlen(source), "<sdp>",
                             JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(result)) {
        char *message = sdp_exception_string(js->ctx);
        sdp_set_error(error, message ? message : "脚本语法错误");
        free(message);
        JS_FreeValue(js->ctx, result);
        FlameJSFree(js);
        return NULL;
    }
    JS_FreeValue(js->ctx, result);
    return js;
}

char *FlameJSCallJSON(FlameJS *js, const char *function, const char *json,
                    char **error) {
    if (!js || !function) { sdp_set_error(error, "脚本实例无效"); return NULL; }
    js->deadline = flame_now() + js->timeLimit;
    JSValue arg = JS_ParseJSON(js->ctx, json ? json : "{}",
                               json ? strlen(json) : 2, "<ctx>");
    if (JS_IsException(arg)) {
        char *message = sdp_exception_string(js->ctx);
        sdp_set_error(error, message ? message : "参数不是合法 JSON");
        free(message);
        return NULL;
    }
    JSValue global = JS_GetGlobalObject(js->ctx);
    JSValue fn = JS_GetPropertyStr(js->ctx, global, function);
    JS_FreeValue(js->ctx, global);
    if (!JS_IsFunction(js->ctx, fn)) {
        JS_FreeValue(js->ctx, fn);
        JS_FreeValue(js->ctx, arg);
        sdp_set_error(error, "脚本没有定义函数");
        return NULL;
    }
    JSValue result = JS_Call(js->ctx, fn, JS_UNDEFINED, 1, &arg);
    JS_FreeValue(js->ctx, fn);
    JS_FreeValue(js->ctx, arg);
    if (JS_IsException(result)) {
        char *message = sdp_exception_string(js->ctx);
        sdp_set_error(error, message ? message : "脚本执行失败");
        free(message);
        JS_FreeValue(js->ctx, result);
        return NULL;
    }
    JSValue text = JS_JSONStringify(js->ctx, result, JS_UNDEFINED, JS_UNDEFINED);
    JS_FreeValue(js->ctx, result);
    if (JS_IsException(text) || JS_IsUndefined(text)) {
        if (JS_IsException(text)) {
            char *message = sdp_exception_string(js->ctx);
            sdp_set_error(error, message ? message : "返回值不能序列化为 JSON");
            free(message);
        } else {
            sdp_set_error(error, "脚本必须返回对象");
        }
        JS_FreeValue(js->ctx, text);
        return NULL;
    }
#define SDP_JS_MAX_OUTPUT_BYTES (2 * 1024 * 1024)

    size_t len = 0;
    const char *cstr = JS_ToCStringLen(js->ctx, &len, text);
    if (cstr && len > SDP_JS_MAX_OUTPUT_BYTES) {
        JS_FreeCString(js->ctx, cstr);
        JS_FreeValue(js->ctx, text);
        sdp_set_error(error, "脚本返回值超过大小上限");
        return NULL;
    }
    char *out = cstr ? strdup(cstr) : NULL;
    if (cstr) { JS_FreeCString(js->ctx, cstr); }
    JS_FreeValue(js->ctx, text);
    if (!out) { sdp_set_error(error, "返回值编码失败"); }
    return out;
}

void FlameJSFree(FlameJS *js) {
    if (!js) { return; }
    if (js->ctx) { JS_FreeContext(js->ctx); }
    if (js->rt) { JS_FreeRuntime(js->rt); }
    free(js);
}

void FlameJSFreeString(char *s) { free(s); }
