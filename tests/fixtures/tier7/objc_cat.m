#import <Foundation/Foundation.h>

@interface NSString (MacMoldExt)
- (NSString *)macMoldTag;
@end

@implementation NSString (MacMoldExt)
- (NSString *)macMoldTag {
    return [NSString stringWithFormat:@"[mac-mold:%@]", self];
}
@end
