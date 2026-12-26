#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>
#include <pthread.h>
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
    xh_cb_state_fn cb = self.on_state;
    if (cb) {
        cb((int32_t)central.state);
    }
    if (central.state == CBManagerStatePoweredOn) {
        [self startScanningIfReady];
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    xh_cb_adv_fn cb = self.on_adv;
    if (!cb || advertisementData == nil) {
        return;
    }
    // Fast pointer nil check drops >90% Apple Continuity / unrelated noise frames
    // without invoking Objective-C isKindOfClass: or enumerator allocations.
    id rawSvc = [advertisementData objectForKey:CBAdvertisementDataServiceDataKey];
    id rawMfr = [advertisementData objectForKey:CBAdvertisementDataManufacturerDataKey];
    if (rawSvc == nil && rawMfr == nil) {
        return;
    }
    int32_t rssi = RSSI ? (int32_t)[RSSI intValue] : -75;
    if (rssi >= 0 || rssi < -127) {
        rssi = -75;
    }
    const char *uuid_utf8 = NULL;
    if (rawMfr != nil && [rawMfr isKindOfClass:[NSData class]]) {
        NSData *mfrData = (NSData *)rawMfr;
        const uint8_t *mb = (const uint8_t *)mfrData.bytes;
        if (mb != NULL && mfrData.length >= 13 && mb[0] == 0x8F && mb[1] == 0x03) {
            uint8_t ver = (mb[3] >> 4) & 0x0F;
            if ((mb[2] & 0x10) != 0 && ver >= 2 && ver <= 5) {
                uuid_utf8 = peripheral ? [[peripheral.identifier UUIDString] UTF8String] : "";
                cb(0x038F, mb + 2, (size_t)(mfrData.length - 2), rssi, uuid_utf8 ? uuid_utf8 : "");
            }
        }
    }
    if (rawSvc == nil || ![rawSvc isKindOfClass:[NSDictionary class]]) {
        return;
    }
    NSDictionary<CBUUID *, NSData *> *svcData = (NSDictionary<CBUUID *, NSData *> *)rawSvc;
    if (svcData.count == 0) {
        return;
    }
    for (CBUUID *uuid in svcData) {
        NSData *uuidBytes = uuid.data;
        if (uuidBytes.length != 2) {
            continue;
        }
        const uint8_t *ub = (const uint8_t *)uuidBytes.bytes;
        if (ub == NULL) {
            continue;
        }
        // CoreBluetooth CBUUID.data is big-endian (e.g. FE 95 for 0xFE95)
        uint16_t u16 = ((uint16_t)ub[0] << 8) | (uint16_t)ub[1];
        // 0xFE95 MiBeacon, 0x1828 Mesh Proxy, 0x1827 Mesh Prov, 0xFCD2 BTHome v2, 0xFDCD Qingping, 0x181A ATC/PVVX, 0xFD3D SwitchBot, 0xFD2D Xiaomi Mesh2
        if (u16 != 0xFE95 && u16 != 0x1828 && u16 != 0x1827 &&
            u16 != 0xFCD2 && u16 != 0xFDCD && u16 != 0x181A &&
            u16 != 0xFD3D && u16 != 0xFD2D) {
            continue;
        }
        NSData *payload = [svcData objectForKey:uuid];
        if (payload != nil && [payload isKindOfClass:[NSData class]] && payload.length > 0 && payload.bytes != NULL) {
            if (uuid_utf8 == NULL) {
                uuid_utf8 = peripheral ? [[peripheral.identifier UUIDString] UTF8String] : "";
            }
            cb(u16, (const uint8_t *)payload.bytes, (size_t)payload.length, rssi, uuid_utf8 ? uuid_utf8 : "");
        }
    }
}
@end

static pthread_mutex_t g_delegate_mu = PTHREAD_MUTEX_INITIALIZER;
static XhCentralDelegate *g_delegate = nil;
static const void *kXhCbQueueKey = &kXhCbQueueKey;

static NSArray<CBUUID *> *xh_build_service_filter(void) {
    const char *strict = getenv("XIAOMIHUB_BLE_STRICT_UUID_FILTER");
    if (strict != NULL && strcmp(strict, "1") == 0) {
        return @[
            [CBUUID UUIDWithString:@"FE95"],
            [CBUUID UUIDWithString:@"1828"],
            [CBUUID UUIDWithString:@"1827"],
            [CBUUID UUIDWithString:@"FCD2"],
            [CBUUID UUIDWithString:@"FDCD"],
            [CBUUID UUIDWithString:@"181A"],
            [CBUUID UUIDWithString:@"FD3D"],
            [CBUUID UUIDWithString:@"FD2D"]
        ];
    }
    return nil;
}

int32_t xh_macos_cb_start(xh_cb_adv_fn on_adv, xh_cb_state_fn on_state) {
    @autoreleasepool {
        pthread_mutex_lock(&g_delegate_mu);
        XhCentralDelegate *del = g_delegate;
        if (del == nil) {
            del = [[XhCentralDelegate alloc] init];
            del.on_adv = on_adv;
            del.on_state = on_state;
            del.want_scan = YES;
            del.serviceFilter = xh_build_service_filter();
            del.queue = dispatch_queue_create("io.xiaomihub.cb", DISPATCH_QUEUE_SERIAL);
            if (del.queue == nil) {
                del.on_adv = NULL;
                del.on_state = NULL;
                del.want_scan = NO;
                pthread_mutex_unlock(&g_delegate_mu);
                return -1;
            }
            dispatch_queue_set_specific(del.queue, kXhCbQueueKey, (void *)1, NULL);
            del.mgr = [[CBCentralManager alloc] initWithDelegate:del
                                                           queue:del.queue
                                                         options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
            if (del.mgr == nil) {
                del.on_adv = NULL;
                del.on_state = NULL;
                del.want_scan = NO;
                del.queue = nil;
                pthread_mutex_unlock(&g_delegate_mu);
                return -1;
            }
            g_delegate = del;
            pthread_mutex_unlock(&g_delegate_mu);
            return 0;
        }
        pthread_mutex_unlock(&g_delegate_mu);
        void (^startBlock)(void) = ^{
            del.on_adv = on_adv;
            del.on_state = on_state;
            del.want_scan = YES;
            [del startScanningIfReady];
        };
        if (dispatch_get_specific(kXhCbQueueKey) != NULL) {
            startBlock();
        } else {
            dispatch_sync(del.queue, startBlock);
        }
        return 0;
    }
}

void xh_macos_cb_stop(void) {
    @autoreleasepool {
        pthread_mutex_lock(&g_delegate_mu);
        XhCentralDelegate *del = g_delegate;
        pthread_mutex_unlock(&g_delegate_mu);
        if (del == nil) {
            return;
        }
        void (^stopBlock)(void) = ^{
            del.want_scan = NO;
            del.on_adv = NULL;
            del.on_state = NULL;
            if (del.mgr.isScanning) {
                [del.mgr stopScan];
            }
        };
        if (dispatch_get_specific(kXhCbQueueKey) != NULL) {
            stopBlock();
        } else {
            dispatch_sync(del.queue, stopBlock);
        }
    }
}
