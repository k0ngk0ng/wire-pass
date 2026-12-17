#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdint.h>

int32_t wp_macos_bio_available(void) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *err = nil;
        BOOL can = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&err];
        if (!can || ctx.biometryType == LABiometryTypeNone) {
            return 0;
        }
        return 1;
    }
}

int32_t wp_macos_bio_verify(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *err = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&err] ||
            ctx.biometryType == LABiometryTypeNone) {
            return 2;
        }
        NSString *reason = reason_utf8 != NULL
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"WirePass";
        if (reason == nil || reason.length == 0) {
            reason = @"WirePass";
        }
        dispatch_semaphore_t sema = dispatch_semaphore_create(0);
        __block BOOL verified = NO;
        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
            localizedReason:reason
                      reply:^(BOOL success, NSError *evalErr) {
                          verified = (success && evalErr == nil);
                          dispatch_semaphore_signal(sema);
                      }];
        dispatch_semaphore_wait(sema, DISPATCH_TIME_FOREVER);
        return verified ? 0 : 1;
    }
}
