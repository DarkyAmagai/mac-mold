#import <Foundation/Foundation.h>
#include <stdio.h>

@interface NSString (MacMoldExt)
- (NSString *)macMoldTag;
@end

@interface Greeter : NSObject
@property (nonatomic, copy) NSString *prefix;
- (instancetype)initWithPrefix:(NSString *)prefix;
- (NSString *)greet:(NSString *)name;
@end

@implementation Greeter
- (instancetype)initWithPrefix:(NSString *)prefix {
    self = [super init];
    if (self) {
        _prefix = [prefix copy];
    }
    return self;
}
- (NSString *)greet:(NSString *)name {
    return [NSString stringWithFormat:@"%@ %@", self.prefix, name];
}
@end

int main(void) {
    @autoreleasepool {
        Greeter *g = [[Greeter alloc] initWithPrefix:@"Hello"];
        NSArray<NSString *> *items = @[ @"arm64", @"objc", @"arc" ];
        NSString *joined = [items componentsJoinedByString:@"+"];
        NSString *tagged = [joined macMoldTag];
        NSString *msg = [g greet:tagged];

        NSString *caught = @"none";
        @try {
            @throw [NSException exceptionWithName:@"MacMoldTestException"
                                           reason:@"objc-exc-ok"
                                         userInfo:nil];
        } @catch (NSException *ex) {
            caught = [ex reason];
        }

        printf("objc: msg=%s caught=%s\n", [msg UTF8String], [caught UTF8String]);
    }
    return 0;
}
