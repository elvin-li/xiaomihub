use super::*;
use crate::ble::{parse_live_mibeacon_objects_ref, publish_mibeacon_notify, AuthedBle};
use crate::bus::MipsBus;
use crate::integrations::unihome_link::{PIID_ACTION, PIID_TEMPERATURE, SENSOR_SIID};
use crate::primary::geek::harness::{node, Harness};
use serde_json::json;

/// Cached `ble_spec_query_prod` answer of a temperature sensor with a button (pdid 21003).
const ACK_SENSOR_BUTTON: &str = r#"{"result":{"operation":"ble_spec_query_prod","pdid":21003,"ttl":1800,"size":7,"pidrule":[{"siid":2,"piid":1001,"intvl":600,"delta":0.5,"type":"float"},{"siid":2,"piid":1002,"intvl":600,"delta":1,"type":"uint8"},{"siid":4,"piid":1003,"intvl":600,"delta":1,"type":"uint8"}],"eidrule":[{"siid":5,"eiid":1012,"intvl":0,"delta":0,"piids":[]},{"siid":5,"eiid":1028,"intvl":0,"delta":0,"piids":[]}]}}"#;
/// A remote whose click events name the button in argument 1 (pdid 6473 shape).
const ACK_REMOTE: &str = r#"{"result":{"operation":"ble_spec_query_prod","pdid":6473,"ttl":1800,"size":6,"pidrule":[{"siid":2,"piid":1003,"intvl":600,"delta":1,"type":"uint8"}],"eidrule":[{"siid":3,"eiid":1012,"intvl":0,"delta":0,"piids":[{"piid":1,"type":"uint8","name":"Button Type"}]}]}}"#;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("xh_specmap_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_rpc_db(root: &Path) {
    let dir = root.join("share/custom/bt_service");
    std::fs::create_dir_all(&dir).unwrap();
    let c = Connection::open(dir.join("bt_service_rpc.db")).unwrap();
    c.execute_batch("CREATE TABLE _sync_ble_spec_query_prod(req TEXT NOT NULL, offset INTEGER NOT NULL, ack TEXT NOT NULL, timeout INTEGER NOT NULL, PRIMARY KEY (req, offset));").unwrap();
    for (req, ack) in [("21003", ACK_SENSOR_BUTTON), ("6473", ACK_REMOTE)] {
        c.execute("INSERT INTO _sync_ble_spec_query_prod VALUES (?1, 0, ?2, 3600)", [req, ack]).unwrap();
    }
}

fn write_dict_db(root: &Path, rules: &[[&str; 5]], args: &[[&str; 3]]) {
    let dir = root.join("share/custom/appMsg");
    std::fs::create_dir_all(&dir).unwrap();
    let c = Connection::open(dir.join("appMsgDictionary.db")).unwrap();
    c.execute_batch(
        "CREATE TABLE rules (model TEXT,srcKey TEXT,targetKey TEXT,targetKeyExpression TEXT,valueTranslationType INTEGER,valueExpression TEXT,additionalGetMethod TEXT,subscribePropName TEXT,setMethodExpression TEXT,additionalMethod TEXT,updateTime INTEGER);
         CREATE TABLE spec_event_arguments (model TEXT,topic TEXT,arguments TEXT);",
    )
    .unwrap();
    for [model, src, target, texpr, vexpr] in rules {
        let t = (!target.is_empty()).then_some(*target);
        let te = (!texpr.is_empty()).then_some(*texpr);
        c.execute(
            "INSERT INTO rules (model, srcKey, targetKey, targetKeyExpression, valueTranslationType, valueExpression) VALUES (?1,?2,?3,?4,4,?5)",
            rusqlite::params![model, src, t, te, vexpr],
        )
        .unwrap();
    }
    for [model, topic, a] in args {
        c.execute("INSERT INTO spec_event_arguments VALUES (?1,?2,?3)", [model, topic, a]).unwrap();
    }
}

fn models(m: &[&str]) -> HashSet<String> {
    m.iter().map(|s| s.to_string()).collect()
}

fn prop(siid: u32, piid: u32, value: Value) -> SpecMsg {
    SpecMsg::Prop { siid, piid, value }
}

fn event(siid: u32, eiid: u32, args: Vec<(u32, Value)>) -> SpecMsg {
    SpecMsg::Event { siid, eiid, args }
}

#[test]
fn spec_object_eids_carry_their_spec_ids() {
    let id = |eid| spec_id_of_eid(eid).map(|s| (s.is_event, s.siid, s.id));
    // The ids the official hub's cached product rules list (siid/piid/eiid).
    assert_eq!(id(0x4C01), Some((false, 3, 1001)), "temperature");
    assert_eq!(id(0x4803), Some((false, 2, 1003)), "battery on service 2");
    assert_eq!(id(0x5003), Some((false, 4, 1003)), "battery on service 4");
    assert_eq!(id(0x4850), Some((false, 2, 1080)));
    assert_eq!(id(0x5412), Some((false, 5, 1018)));
    assert_eq!(id(0x4C14), Some((false, 3, 1020)));
    assert_eq!(id(0x4A01), Some((true, 2, 1001)));
    assert_eq!(id(0x4A1C), Some((true, 2, 1028)), "device reset");
    assert_eq!(id(0x4E0C), Some((true, 3, 1012)), "single click on service 3");
    assert_eq!(id(0x560C), Some((true, 5, 1012)));
    assert_eq!(id(0x560E), Some((true, 5, 1014)), "long press");
    // Legacy ids, service 0 and anything past the spec range are not spec objects.
    for eid in [0x1004, 0x100A, 0x3FFF, 0x4000, 0x43FF, 0x8000, 0xFFFF] {
        assert_eq!(id(eid), None, "{eid:#06x}");
    }
}

#[test]
fn spec_object_values_decode_by_rule_type_or_length() {
    let cat = SpecCatalog::empty();
    // Without a product rule: float ids read f32, others unsigned integers by length.
    let t = 23.4f32.to_le_bytes();
    assert_eq!(cat.translate("m", 1, 0x4C01, &t), vec![prop(3, 1001, json!(23.4))]);
    assert_eq!(cat.translate("m", 1, 0x4C01, &[1]), vec![prop(3, 1001, json!(1))]);
    assert_eq!(cat.translate("m", 1, 0x5003, &[87]), vec![prop(4, 1003, json!(87))]);
    assert_eq!(cat.translate("m", 1, 0x4818, &600u32.to_le_bytes()), vec![prop(2, 1024, json!(600))]);
    assert_eq!(cat.translate("m", 1, 0x4804, &[0x34, 0x12]), vec![prop(2, 1004, json!(0x1234))]);
    assert_eq!(cat.translate("m", 1, 0x4C01, &f32::NAN.to_le_bytes()), vec![prop(3, 1001, json!(0x7FC0_0000u32))]);
    assert!(cat.translate("m", 1, 0x4850, &[]).is_empty(), "a property needs data");
    assert!(cat.translate("m", 1, 0x0000, &[1]).is_empty());
    assert!(cat.translate("m", 1, 0x9000, &[1]).is_empty());
}

#[test]
fn spec_object_events_and_arguments() {
    let cat = SpecCatalog::empty();
    assert_eq!(cat.translate("m", 1, 0x560C, &[]), vec![event(5, 1012, vec![])]);
    assert_eq!(cat.translate("m", 1, 0x4A01, &[]), vec![event(2, 1001, vec![])]);
    // No product rule: a payload becomes argument 1.
    assert_eq!(cat.translate("m", 1, 0x4E0D, &[2]), vec![event(3, 1013, vec![(1, json!(2))])]);

    let root = tmp_dir("rules");
    write_rpc_db(&root);
    let cat = SpecCatalog::load(&root, &models(&[]));
    // Product 6473: event 3.1012 has one uint8 argument "Button Type".
    assert_eq!(cat.translate("m", 6473, 0x4E0C, &[3]), vec![event(3, 1012, vec![(1, json!(3))])]);
    assert_eq!(cat.translate("m", 6473, 0x4E0C, &[]), vec![event(3, 1012, vec![])], "no payload, no argument");
    // Product 21003: temperature is a float, humidity a uint8, events carry nothing.
    assert_eq!(cat.translate("m", 21003, 0x4801, &22.5f32.to_le_bytes()), vec![prop(2, 1001, json!(22.5))]);
    assert_eq!(cat.translate("m", 21003, 0x4802, &[61]), vec![prop(2, 1002, json!(61))]);
    assert_eq!(cat.translate("m", 21003, 0x560E, &[]), vec![event(5, 1014, vec![])]);
    // A rule type wins over the length heuristic: a uint8 rule on a 4-byte payload reads one byte.
    assert_eq!(cat.translate("m", 21003, 0x4802, &[61, 0, 0, 0]), vec![prop(2, 1002, json!(61))]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_objects_map_through_the_model_rules() {
    let root = tmp_dir("legacy");
    let sht = "miaomiaoce.sensor_ht.t2";
    let remote = "yeelink.remote.remote";
    let smoke = "lumi.sensor_smoke.mcn02";
    let lamp = "yeelink.light.nl1";
    write_dict_db(
        &root,
        &[
            [sht, "prop.4100", "prop.2.1", "", r#"printf("%d",parseInt(reverseBytes(subStr(srcValue, 0, 4)), 16, 16))/10"#],
            [sht, "prop.4102", "prop.2.2", "", r#"printf("%d",parseInt(reverseBytes(subStr(srcValue, 0, 4)), 16, 64))/10"#],
            [sht, "prop.4106", "prop.3.1", "", "parseInt(subStr(srcValue, 0, 2), 16, 64)"],
            // Reverse-direction rules (spec to profile) are not read.
            [sht, "prop.2.1", "prop.4100", "", r#""....""#],
            [remote, "event.4097", "", r#"if(subStr(srcValue[0],4,6) == "00") {"event.2.1"} else if(subStr(srcValue[0],4,6) == "01") {"event.2.2"} else if(subStr(srcValue[0],4,6) == "02") {"event.2.3"}"#, "[]"],
            [smoke, "prop.4117", "", r#"if( parseInt(srcValue, 16, 64) == 1) { "event.2.1" } else { "prop.2.1" }"#, r#"if(targetKey == "event.2.1") { [] }else if(targetKey == "prop.2.1") { if( parseInt(srcValue, 16, 64) == 0 ) { 1 } else if( parseInt(srcValue, 16, 64) == 2 ) { 2 } }"#],
            [lamp, "event.15", "event.2.1", "", "[]"],
            [lamp, "prop.4119", "prop.2.1", "", "toInt(parseInt(reverseBytes(subStr(srcValue,0,6)),16,64)/60)"],
            [lamp, "event.7", "event.3.1", "", "[srcValue[0]]"],
        ],
        &[[lamp, "event.3.1", "[1]"]],
    );
    let cat = SpecCatalog::load(&root, &models(&[sht, remote, smoke, lamp, "no.rules.model"]));

    assert_eq!(cat.translate(sht, 0, 0x1004, &[0xEB, 0x00]), vec![prop(2, 1, json!(23.5))]);
    assert_eq!(cat.translate(sht, 0, 0x1004, &[0xF6, 0xFF]), vec![prop(2, 1, json!(-1))]);
    assert_eq!(cat.translate(sht, 0, 0x1006, &[0x36, 0x02]), vec![prop(2, 2, json!(56.6))]);
    assert_eq!(cat.translate(sht, 0, 0x100A, &[0x5A]), vec![prop(3, 1, json!(90))]);
    // No rule for the object or an unparsable payload translates to nothing; a model without
    // dictionary rows falls back to the built-in sensor table.
    assert!(cat.translate(sht, 0, 0x1007, &[1, 2, 3]).is_empty());
    assert!(cat.translate("no.rules.model", 0, 0x100A, &[0x5A]) == vec![prop(3, 1, json!(90))]);
    assert_eq!(cat.translate("not.in.the.db", 0, 0x100A, &[0x5A]), vec![prop(3, 1, json!(90))], "built-in table fallback");
    assert!(cat.translate(sht, 0, 0x1004, &[]).is_empty());

    // Button: the third payload byte picks the event.
    assert_eq!(cat.translate(remote, 0, 0x1001, &[0, 0, 0]), vec![event(2, 1, vec![])]);
    assert_eq!(cat.translate(remote, 0, 0x1001, &[0, 0, 2]), vec![event(2, 3, vec![])]);
    assert!(cat.translate(remote, 0, 0x1001, &[0, 0, 9]).is_empty());

    // The same object becomes an event or a property depending on the value.
    assert_eq!(cat.translate(smoke, 0, 0x1015, &[1]), vec![event(2, 1, vec![])]);
    assert_eq!(cat.translate(smoke, 0, 0x1015, &[2]), vec![prop(2, 1, json!(2))]);
    assert!(cat.translate(smoke, 0, 0x1015, &[9]).is_empty());

    // Object 15 also resets the idle-time properties, as the official feed does.
    assert_eq!(cat.translate(lamp, 0, 0x000F, &[1, 0, 0]), vec![event(2, 1, vec![]), prop(2, 1, json!(0))]);
    // Event arguments need a `spec_event_arguments` row of the same length.
    assert_eq!(cat.translate(lamp, 0, 0x0007, &[1]), vec![event(3, 1, vec![(1, json!("01"))])]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_event_with_arguments_but_no_argument_row_is_dropped() {
    let root = tmp_dir("noargs");
    write_dict_db(&root, &[["m.x.1", "event.7", "event.3.1", "", "[srcValue[0]]"]], &[]);
    let cat = SpecCatalog::load(&root, &models(&["m.x.1"]));
    assert!(cat.translate("m.x.1", 0, 0x0007, &[1]).is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn lock_events_that_need_operation_method_are_skipped() {
    let root = tmp_dir("lock");
    write_dict_db(
        &root,
        &[["m.lock.1", "event.11", "", r#"if(true){"event.2.1"}"#, "[operationMethod(srcValue[0])]"]],
        &[["m.lock.1", "event.2.1", "[1]"]],
    );
    let cat = SpecCatalog::load(&root, &models(&["m.lock.1"]));
    assert!(cat.translate("m.lock.1", 0, 0x000B, &[0; 9]).is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn without_a_dictionary_the_built_in_table_covers_the_common_sensors() {
    let cat = SpecCatalog::empty();
    assert_eq!(cat.translate("any.model", 0, 0x1004, &[0xEB, 0x00]), vec![prop(2, 1, json!(23.5))]);
    assert_eq!(cat.translate("any.model", 0, 0x1006, &[0x36, 0x02]), vec![prop(2, 2, json!(56.6))]);
    assert_eq!(cat.translate("any.model", 0, 0x100A, &[0x64]), vec![prop(3, 1, json!(100))]);
    assert!(cat.translate("any.model", 0, 0x1007, &[1, 2, 3]).is_empty());
    // A missing data dir loads the same empty catalog.
    let none = SpecCatalog::load(Path::new("/nonexistent/xh"), &models(&["any.model"]));
    assert_eq!(none.translate("any.model", 0, 0x100A, &[0x64]), vec![prop(3, 1, json!(100))]);
}

#[test]
fn payload_shapes_match_the_official_notifications() {
    let p = prop(3, 1001, json!(23.4)).to_payload("blt.3.x");
    assert_eq!(p, json!({"did": "blt.3.x", "siid": 3, "piid": 1001, "value": 23.4, "type": "property", "origin": "mibeacon"}));
    let e = event(5, 1012, vec![(1, json!(2))]).to_payload("blt.3.x");
    assert_eq!(
        e,
        json!({"did": "blt.3.x", "siid": 5, "eiid": 1012, "arguments": [{"piid": 1, "value": 2}], "type": "event", "origin": "mibeacon"})
    );
}

fn authed(did: &str, model: &str) -> AuthedBle {
    AuthedBle {
        did: did.into(),
        pdid: 0,
        model: model.into(),
        key: vec![0; 16],
        cipher: None,
        notify_topic: format!("local/appMsg/notify/iot/{did}"),
    }
}

fn drain(rx: &mut tokio::sync::mpsc::Receiver<crate::bus::BusMessage>) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        assert_eq!(&*m.topic, "local/appMsg/notify/iot/blt.3.t1");
        out.push(serde_json::from_slice(&m.payload).unwrap());
    }
    out
}

#[test]
fn mibeacon_frame_publishes_legacy_and_spec_messages_on_the_bus() {
    let bus = MipsBus::new();
    let mut rx = bus.subscribe("local/appMsg/notify/iot/#");
    let dev = authed("blt.3.t1", "some.sensor.model");
    let cat = SpecCatalog::empty();
    // Plaintext TLVs of one frame: temperature 23.4 (0x4C01, f32), then a single click (0x560C, no data).
    let mut pt = vec![0x01, 0x4C, 0x04];
    pt.extend_from_slice(&23.4f32.to_le_bytes());
    pt.extend_from_slice(&[0x0C, 0x56, 0x00]);
    let objs = parse_live_mibeacon_objects_ref(&pt);
    assert_eq!(objs.len(), 2);
    let bus_props = objs
        .iter()
        .flat_map(|(eid, data)| super::super::mibeacon::decode_mibeacon_eid_views(*eid, data, true).bus)
        .collect::<Vec<_>>();
    publish_mibeacon_notify(&bus, &dev, 21003, &bus_props, &objs, &cat);

    let msgs = drain(&mut rx);
    let legacy: Vec<&Value> = msgs.iter().filter(|m| m.get("type").is_none()).collect();
    let spec: Vec<&Value> = msgs.iter().filter(|m| m.get("type").is_some()).collect();
    // Legacy view: synthetic service 90, plain `{did,siid,piid,value}` as before.
    assert_eq!(legacy.len(), 2, "{msgs:?}");
    assert_eq!(
        legacy[0],
        &json!({"did": "blt.3.t1", "siid": SENSOR_SIID, "piid": PIID_TEMPERATURE, "value": 23.4})
    );
    assert_eq!(
        legacy[1],
        &json!({"did": "blt.3.t1", "siid": SENSOR_SIID, "piid": PIID_ACTION, "value": "single"})
    );
    // Spec view: real ids, property then event.
    assert_eq!(spec.len(), 2, "{msgs:?}");
    assert_eq!(
        spec[0],
        &json!({"did": "blt.3.t1", "siid": 3, "piid": 1001, "value": 23.4, "type": "property", "origin": "mibeacon"})
    );
    assert_eq!(
        spec[1],
        &json!({"did": "blt.3.t1", "siid": 5, "eiid": 1012, "arguments": [], "type": "event", "origin": "mibeacon"})
    );
}

#[test]
fn nothing_is_built_without_a_subscriber() {
    let bus = MipsBus::new();
    let dev = authed("blt.3.t1", "m");
    let objs = [(0x560Cu16, &[][..])];
    publish_mibeacon_notify(&bus, &dev, 1, &[], &objs, &SpecCatalog::empty());
    let mut rx = bus.subscribe("local/appMsg/notify/iot/#");
    assert!(rx.try_recv().is_err());
}

fn sig(id: &str) -> Value {
    node(id, "signalOr", json!({}), json!({"input1": null, "input2": null, "input3": null}), json!({"output": []}))
}

#[test]
fn geek_device_input_fires_on_ble_spec_event_and_property() {
    let mut h = Harness::new();
    let click = node(
        "btn",
        "deviceInput",
        json!({"did": "blt.3.t1", "siid": 5, "eiid": 1012, "arguments": []}),
        json!({}),
        json!({"output": ["s.input1"]}),
    );
    let warm = node(
        "warm",
        "deviceInput",
        json!({"did": "blt.3.t1", "siid": 3, "piid": 1001, "dtype": "float", "operator": ">", "v1": 25}),
        json!({}),
        json!({"output": ["s.input2"]}),
    );
    h.add_graph("g", vec![click, warm, sig("s")]).unwrap();
    h.expect_log(&[r#"|r|g|{"enable":true}"#]);

    let ev = event(5, 1012, vec![]).to_payload("blt.3.t1");
    assert!(h.notify(ev.clone()), "the click node listens to the spec event");
    h.expect_log(&["|l|g|btn.output|s.input1|null"]);
    h.notify(ev);
    h.expect_log(&["|l|g|btn.output|s.input1|null"]);
    // Another button service or another device does not fire it.
    assert!(!h.notify(event(3, 1012, vec![]).to_payload("blt.3.t1")));
    assert!(!h.notify(event(5, 1012, vec![]).to_payload("blt.3.other")));

    assert!(h.notify(prop(3, 1001, json!(26.5)).to_payload("blt.3.t1")));
    h.expect_log(&["|l|g|warm.output|s.input2|null"]);
}

#[test]
fn geek_device_input_matches_event_arguments_from_spec_payload() {
    let mut h = Harness::new();
    let n = node(
        "btn",
        "deviceInput",
        json!({"did": "r1", "siid": 3, "eiid": 1012, "arguments": [{"piid": 1, "dtype": "int", "operator": "=", "v1": 2}]}),
        json!({}),
        json!({"output": ["s.input1"]}),
    );
    h.add_graph("g", vec![n, sig("s")]).unwrap();
    h.expect_log(&[r#"|r|g|{"enable":true}"#]);
    h.notify(event(3, 1012, vec![(1, json!(1))]).to_payload("r1"));
    h.expect_log(&[]);
    h.notify(event(3, 1012, vec![(1, json!(2))]).to_payload("r1"));
    h.expect_log(&["|l|g|btn.output|s.input1|null"]);
}


#[test]
fn huge_operator_chains_are_rejected_not_overflowing_the_stack() {
    // A long `1+1+…` chain once built a tree deep enough to overflow a 2 MiB stack in `eval`.
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let chain = vec!["1"; 5000].join("+");
            assert!(super::expr::Expr::parse(&chain).is_err());
            let idx = format!("srcValue{}", "[0]".repeat(400));
            assert!(super::expr::Expr::parse(&idx).is_err());
            let ok = vec!["1"; 60].join("+");
            assert!(super::expr::Expr::parse(&ok).is_ok());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn bad_rows_are_skipped_and_unknown_models_use_the_built_in_table() {
    let root = tmp_dir("badrows");
    write_rpc_db(&root);
    write_dict_db(&root, &[["m.a", "prop.4100", "prop.2.1", "", "parseInt(subStr(srcValue, 0, 2), 16, 64)"]], &[]);
    let dict = Connection::open(root.join("share/custom/appMsg/appMsgDictionary.db")).unwrap();
    dict.execute("INSERT INTO spec_event_arguments VALUES ('m.a', 'event.2.1', NULL)", []).unwrap();
    dict.execute("INSERT INTO rules (model, srcKey) VALUES ('m.a', NULL)", []).unwrap();
    let rpc = Connection::open(root.join("share/custom/bt_service/bt_service_rpc.db")).unwrap();
    rpc.execute_batch("CREATE TABLE t2 AS SELECT * FROM _sync_ble_spec_query_prod; DROP TABLE _sync_ble_spec_query_prod;
        CREATE TABLE _sync_ble_spec_query_prod(req TEXT, offset INTEGER, ack TEXT, timeout INTEGER);
        INSERT INTO _sync_ble_spec_query_prod SELECT * FROM t2; INSERT INTO _sync_ble_spec_query_prod VALUES ('999', 0, NULL, 0);").unwrap();
    let cat = SpecCatalog::load(&root, &models(&["m.a", "m.other"]));
    assert_eq!(cat.translate("m.a", 0, 0x1004, &[0x05, 0x00]), vec![prop(2, 1, json!(5))], "a NULL row dropped the model");
    assert!(!cat.translate("x", 21003, 0x4C01, &[0, 0, 0xB8, 0x41]).is_empty(), "a NULL ack row dropped every product");
    // A model with no dictionary rows falls back to temperature/humidity/battery.
    assert_eq!(cat.translate("m.other", 0, 0x100A, &[0x50]), vec![prop(3, 1, json!(80))]);
    let _ = std::fs::remove_dir_all(&root);
}
