#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef void (*xh_cb_adv_fn)(uint16_t uuid16, const uint8_t *data, size_t len, int32_t rssi, const char *name_utf8);
typedef void (*xh_cb_state_fn)(int32_t state);

@interface XhCentralDelegate : NSObject <CBCentralManagerDelegate>
@property (nonatomic, strong) CBCentralManager *mgr;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, strong) NSArray<CBUUID *> *serviceFilter;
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
        // Note: MiBeacon/BTHome passive broadcasters sometimes put UUIDs only in ServiceData
        // rather than advertised ServiceUUIDs; when XIAOMIHUB_BLE_STRICT_UUID_FILTER=1 is set we
        // pass the explicit CBUUID array to bluetoothd, otherwise we fast-short-circuit nil
        // ServiceData pointers before any ObjC runtime type inspection.
        [self.mgr scanForPeripheralsWithServices:self.serviceFilter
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
    if (!self.on_adv || advertisementData == nil) {
        return;
    }
    // Fast pointer nil check drops >90% Apple Continuity / manufacturer-only noise frames
    // without invoking Objective-C isKindOfClass: or enumerator allocations.
    id rawSvc = [advertisementData objectForKey:CBAdvertisementDataServiceDataKey];
    if (rawSvc == nil || ![rawSvc isKindOfClass:[NSDictionary class]]) {
        return;
    }
    NSDictionary<CBUUID *, NSData *> *svcData = (NSDictionary<CBUUID *, NSData *> *)rawSvc;
    if (svcData.count == 0) {
        return;
    }
    int32_t rssi = RSSI ? (int32_t)[RSSI intValue] : -75;
    if (rssi >= 0 || rssi < -127) {
        rssi = -75;
    }
    for (CBUUID *uuid in svcData) {
        NSData *uuidBytes = uuid.data;
        if (uuidBytes.length != 2) {
            continue;
        }
        const uint8_t *ub = (const uint8_t *)uuidBytes.bytes;
        // CoreBluetooth CBUUID.data is big-endian (e.g. FE 95 for 0xFE95)
        uint16_t u16 = ((uint16_t)ub[0] << 8) | (uint16_t)ub[1];
        // 0xFE95 MiBeacon, 0x1828 Mesh Proxy, 0x1827 Mesh Prov, 0xFCD2 BTHome v2, 0xFDCD Qingping, 0xFD2D Xiaomi Mesh2
        if (u16 != 0xFE95 && u16 != 0x1828 && u16 != 0x1827 &&
            u16 != 0xFCD2 && u16 != 0xFDCD && u16 != 0xFD2D) {
            continue;
        }
        NSData *payload = [svcData objectForKey:uuid];
        if (payload != nil && [payload isKindOfClass:[NSData class]] && payload.length > 0) {
            self.on_adv(u16, (const uint8_t *)payload.bytes, (size_t)payload.length, rssi, "");
        }
    }
}
@end

static XhCentralDelegate *g_delegate = nil;

static NSArray<CBUUID *> *xh_build_service_filter(void) {
    const char *strict = getenv("XIAOMIHUB_BLE_STRICT_UUID_FILTER");
    if (strict != NULL && strcmp(strict, "1") == 0) {
        return @[
            [CBUUID UUIDWithString:@"FE95"],
            [CBUUID UUIDWithString:@"1828"],
            [CBUUID UUIDWithString:@"1827"],
            [CBUUID UUIDWithString:@"FCD2"],
            [CBUUID UUIDWithString:@"FDCD"],
            [CBUUID UUIDWithString:@"FD2D"]
        ];
    }
    return nil;
}

int32_t xh_macos_cb_start(xh_cb_adv_fn on_adv, xh_cb_state_fn on_state) {
    @autoreleasepool {
        if (g_delegate == nil) {
            XhCentralDelegate *del = [[XhCentralDelegate alloc] init];
            del.on_adv = on_adv;
            del.on_state = on_state;
            del.want_scan = YES;
            del.serviceFilter = xh_build_service_filter();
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
        if (g_delegate == nil) {
            return;
        }
        dispatch_async(g_delegate.queue, ^{
            g_delegate.want_scan = NO;
            if (g_delegate.mgr.isScanning) {
                [g_delegate.mgr stopScan];
            }
        });
    }
}
