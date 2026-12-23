#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <dispatch/dispatch.h>

// Native macOS Touch ID / Device Owner Authentication bridge.
// Returns:
//   1  -> Approved by user via Touch ID or macOS password
//   0  -> Denied or canceled by user
//  -1  -> Authentication policy unavailable (e.g., headless SSH session)
int cloak_touchid_prompt(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *canEvalError = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;

        if (![context canEvaluatePolicy:policy error:&canEvalError]) {
            return -1;
        }

        NSString *reason = reason_utf8 != NULL
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"Cloak: Approve agent security action";
        if (reason == nil || [reason length] == 0) {
            reason = @"Cloak: Approve agent security action";
        }

        __block int result = 0;
        dispatch_semaphore_t sema = dispatch_semaphore_create(0);

        [context evaluatePolicy:policy
                localizedReason:reason
                          reply:^(BOOL success, NSError * _Nullable error) {
            (void)error;
            result = success ? 1 : 0;
            dispatch_semaphore_signal(sema);
        }];

        // 60-second safety timeout so a runaway background agent cannot hang forever
        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(sema, timeout) != 0) {
            [context invalidate];
            return 0;
        }
        return result;
    }
}

int cloak_touchid_available(void) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *err = nil;
        BOOL ok = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err];
        return ok ? 1 : 0;
    }
}
