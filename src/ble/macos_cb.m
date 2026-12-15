#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stddef.h>

typedef void (*xh_cb_adv_fn)(uint16_t uuid16, const uint8_t *data, size_t len, int32_t rssi, const char *name_utf8);
typedef void (*xh_cb_state_fn)(int32_t state);

@interface XhCentralDelegate : NSObject <CBCentralManagerDelegate>
@property (nonatomic, strong) CBCentralManager *mgr;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, assign) xh_cb_adv_fn on_adv;
@property (nonatomic, assign) xh_cb_state_fn on_state;
@property (nonatomic, assign) BOOL want_scan;
@end

@implementation XhCentralDelegate
- (void)startScanningIfReady {
    if (!self.want_scan || self.mgr.state != CBManagerStatePoweredOn) {
        return;
    }
    if (!self.mgr.isScanning) {
        [self.mgr scanForPeripheralsWithServices:nil
                                         options:@{CBCentralManagerScanOptionAllowDuplicatesKey: @YES}];
    }
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (self.on_state) {
        self.on_state((int32_t)central.state);
    }
    if (central.state == CBManagerStatePoweredOn) {
        [self startScanningIfReady];
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    if (!self.on_adv) {
        return;
    }
    NSDictionary<CBUUID *, NSData *> *svcData = advertisementData[CBAdvertisementDataServiceDataKey];
    if (![svcData isKindOfClass:[NSDictionary class]] || svcData.count == 0) {
        return;
    }
    int32_t rssi = RSSI ? (int32_t)[RSSI intValue] : -75;
    if (rssi >= 0 || rssi < -127) {
        rssi = -75;
    }
    NSString *localName = advertisementData[CBAdvertisementDataLocalNameKey];
    const char *namePtr = ([localName isKindOfClass:[NSString class]] && localName.length > 0)
        ? [localName UTF8String]
        : "";

    for (CBUUID *uuid in svcData) {
        NSData *uuidBytes = uuid.data;
        if (uuidBytes.length != 2) {
            continue;
        }
        const uint8_t *ub = (const uint8_t *)uuidBytes.bytes;
        // CoreBluetooth CBUUID.data is big-endian (e.g. FE 95 for 0xFE95)
        uint16_t u16 = ((uint16_t)ub[0] << 8) | (uint16_t)ub[1];
        if (u16 != 0xFE95 && u16 != 0x1828 && u16 != 0x1827) {
            continue;
        }
        NSData *payload = svcData[uuid];
        if ([payload isKindOfClass:[NSData class]] && payload.length > 0) {
            self.on_adv(u16, (const uint8_t *)payload.bytes, (size_t)payload.length, rssi, namePtr);
        }
    }
}
@end

static XhCentralDelegate *g_delegate = nil;

int32_t xh_macos_cb_start(xh_cb_adv_fn on_adv, xh_cb_state_fn on_state) {
    @autoreleasepool {
        if (g_delegate == nil) {
            XhCentralDelegate *del = [[XhCentralDelegate alloc] init];
            del.on_adv = on_adv;
            del.on_state = on_state;
            del.want_scan = YES;
            del.queue = dispatch_queue_create("io.xiaomihub.cb", DISPATCH_QUEUE_SERIAL);
            del.mgr = [[CBCentralManager alloc] initWithDelegate:del
                                                           queue:del.queue
                                                         options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
            g_delegate = del;
            return 0;
        }
        dispatch_async(g_delegate.queue, ^{
            g_delegate.on_adv = on_adv;
            g_delegate.on_state = on_state;
            g_delegate.want_scan = YES;
            [g_delegate startScanningIfReady];
        });
        return 0;
    }
}

void xh_macos_cb_stop(void) {
    @autoreleasepool {
        XhCentralDelegate *del = g_delegate;
        if (del == nil) {
            return;
        }
        dispatch_async(del.queue, ^{
            del.want_scan = NO;
            if (del.mgr.isScanning) {
                [del.mgr stopScan];
            }
        });
    }
}
