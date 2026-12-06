#import "HelperShims.h"
#import <Foundation/Foundation.h>

@interface NSXPCConnection (FlameAuditToken)
@property (nonatomic, readonly) audit_token_t auditToken;
@end

bool flame_xpc_get_audit_token(NSXPCConnection *connection, audit_token_t *out_token) {
    if (!connection || !out_token) {
        return false;
    }
    if (![connection respondsToSelector:@selector(auditToken)]) {
        return false;
    }
    *out_token = [connection auditToken];
    return true;
}
