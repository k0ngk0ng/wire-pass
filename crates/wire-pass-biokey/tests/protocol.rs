use biokey_r503::{Error, Hit, R503};
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Wire {
    rx: Cursor<Vec<u8>>,
    tx: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(3);
        self.rx.read(&mut buf[..n])
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(5);
        self.tx.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn packet(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0xef, 1, 255, 255, 255, 255, kind];
    frame.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
    frame.extend_from_slice(data);
    let sum = frame[6..]
        .iter()
        .fold(0u16, |s, x| s.wrapping_add(*x as u16));
    frame.extend_from_slice(&sum.to_be_bytes());
    frame
}

fn ack(data: &[u8]) -> Vec<u8> {
    packet(7, &[&[0u8][..], data].concat())
}
fn params(size: u8) -> Vec<u8> {
    ack(&[0, 0, 0, 9, 0, 200, 0, 3, 255, 255, 255, 255, 0, size, 0, 6])
}
fn mock(frames: &[Vec<u8>]) -> R503<Wire> {
    R503::new(Wire {
        rx: Cursor::new(frames.concat()),
        tx: Vec::new(),
    })
}

#[test]
fn vectors() -> TestResult {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let contents = std::fs::read(root.join("tests/serial_vectors.json"))?;
    let vectors: Vec<(String, Vec<serde_json::Value>, String)> = serde_json::from_slice(&contents)?;
    assert_eq!(vectors.len(), 35);
    for (name, args, payload) in vectors {
        let body = (0..payload.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&payload[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        let reply = match body[0] {
            3 => ack(&[0, 82]),
            4 => ack(&[0, 3, 0, 154]),
            15 => params(2),
            20 => ack(&[1, 2, 3, 4]),
            25 | 31 => ack(&[0; 32]),
            29 => ack(&[0, 1]),
            49 => ack(&[15, 5]),
            50 => ack(&[3, 0, 3, 0, 154]),
            8 | 10 | 22 => [ack(&[]), packet(2, &[2, 1]), packet(8, &[0, 255])].concat(),
            _ => ack(&[]),
        };
        let mut dev = mock(&[vec![85, 239, 0], reply]);
        let mut expected = packet(1, &body);
        let bytes = |n: usize| serde_json::from_value::<Vec<u8>>(args[n].clone());
        let number = |n: usize| serde_json::from_value::<u8>(args[n].clone());
        let word = |n: usize| serde_json::from_value::<u16>(args[n].clone());
        let dword = |n: usize| serde_json::from_value::<u32>(args[n].clone());
        let hit = Hit {
            slot: 3,
            score: 154,
        };
        match name.as_str() {
            "getImage" => dev.get_image()?,
            "genChar" => dev.gen_char(number(0)?)?,
            "match" => assert_eq!(dev.match_score()?, 82),
            "search" => assert_eq!(dev.search(number(0)?, word(1)?, word(2)?)?, hit),
            "regModel" => dev.reg_model()?,
            "storeChar" => dev.store_char(number(0)?, word(1)?)?,
            "loadChar" => dev.load_char(number(0)?, word(1)?)?,
            "upChar" => assert_eq!(dev.up_char(number(0)?)?, [2, 1, 0, 255]),
            "downChar" => {
                dev.down_char(number(0)?, &bytes(1)?)?;
                expected.extend(packet(8, &bytes(1)?));
            }
            "upImage" => assert_eq!(dev.up_image()?, [2, 1, 0, 255]),
            "downImage" => {
                dev.down_image(&bytes(0)?)?;
                expected.extend(packet(8, &bytes(0)?));
            }
            "deleteChar" => dev.delete_char(word(0)?, word(1)?)?,
            "empty" => dev.empty()?,
            "setSysPara" => dev.set_sys_para(number(0)?, number(1)?)?,
            "readSysPara" => assert_eq!(dev.read_sys_para()?.capacity, 200),
            "setPwd" => dev.set_pwd(dword(0)?)?,
            "vfyPwd" => dev.vfy_pwd(dword(0)?)?,
            "getRandomCode" => assert_eq!(dev.get_random_code()?, 0x01020304),
            "setAddr" => dev.set_addr(dword(0)?)?,
            "readInfPage" => assert_eq!(dev.read_inf_page()?, [2, 1, 0, 255]),
            "writeNotepad" => dev.write_notepad(number(0)?, &bytes(1)?)?,
            "readNotepad" => assert_eq!(dev.read_notepad(number(0)?)?, [0; 32]),
            "validTemplateNum" => assert_eq!(dev.valid_template_num()?, 1),
            "readIndexTable" => assert_eq!(dev.read_index_table(number(0)?)?, [0; 32]),
            "getImageEx" => dev.get_image_ex()?,
            "cancel" => dev.cancel()?,
            "handShake" => dev.hand_shake()?,
            "checkSensor" => dev.check_sensor()?,
            "getAlgVer" => assert!(dev.get_alg_ver()?.is_empty()),
            "getFwVer" => assert!(dev.get_fw_ver()?.is_empty()),
            "readProdInfo" => assert!(dev.read_prod_info()?.is_empty()),
            "softRst" => dev.soft_rst()?,
            "auraLedConfig" => {
                dev.aura_led_config(number(0)?, number(1)?, number(2)?, number(3)?)?
            }
            "autoEnroll" => assert_eq!(
                dev.auto_enroll(
                    number(0)?,
                    number(1)? != 0,
                    number(2)? != 0,
                    number(3)? != 0,
                    number(4)? != 0
                )?,
                Some(5)
            ),
            "autoIdentify" => assert_eq!(
                dev.auto_identify(
                    number(0)?,
                    number(1)?,
                    number(2)?,
                    number(3)? != 0,
                    number(4)?
                )?,
                hit
            ),
            _ => return Err(name.into()),
        }
        let wire = dev.into_inner();
        assert_eq!(wire.tx, expected, "{name}");
        assert_eq!(wire.rx.position() as usize, wire.rx.get_ref().len());
    }
    Ok(())
}

#[test]
fn malformed_and_rejected() -> TestResult {
    for i in [2, 6, 7, 8, 10] {
        let mut bad = ack(&[]);
        bad[i] ^= 16;
        let mut dev = mock(&[bad]);
        assert!(dev.hand_shake().is_err());
        assert!(matches!(dev.hand_shake(), Err(Error::Reconnect)));
    }
    for bad in [packet(7, &[]), packet(8, &[0]), ack(&[])[..5].to_vec()] {
        assert!(mock(&[bad]).hand_shake().is_err());
    }
    let mut dev = mock(&[packet(7, &[9]), ack(&[42])]);
    assert!(matches!(
        dev.search(1, 0, 200),
        Err(Error::Sensor {
            command: 4,
            ack: 9,
            ..
        })
    ));
    assert_eq!(dev.command(0x8a, &[7])?, [42]);
    assert!(dev.into_inner().tx.ends_with(&packet(1, &[0x8a, 7])));
    let mut dev = mock(&[]);
    for result in [
        dev.gen_char(0),
        dev.down_char(2, &[]),
        dev.write_notepad(16, &[0; 32]),
        dev.write_notepad(0, &[1]),
        dev.delete_char(0, 0),
    ] {
        assert!(matches!(result, Err(Error::InvalidArgument)));
    }
    assert!(dev.into_inner().tx.is_empty());
    assert!(matches!(
        mock(&[ack(&[0, 4, 0, 7])]).search(1, 0, 4),
        Err(Error::Protocol)
    ));
    Ok(())
}

#[test]
fn transfers() -> TestResult {
    let mut dev = mock(&[params(0), ack(&[])]);
    let info = dev.read_sys_para()?;
    assert_eq!((info.packet_size, info.baud_rate), (32, 57600));
    dev.down_image(&[0; 64])?;
    assert_eq!(
        dev.into_inner().tx,
        [
            packet(1, &[15]),
            packet(1, &[11]),
            packet(2, &[0; 32]),
            packet(8, &[0; 32])
        ]
        .concat()
    );
    assert!(matches!(
        mock(&[ack(&[]), packet(8, &[0; 129])]).up_image(),
        Err(Error::Protocol)
    ));
    assert!(matches!(
        mock(&[params(4)]).read_sys_para(),
        Err(Error::Protocol)
    ));
    let mut updated = ack(&[]);
    updated[2..6].copy_from_slice(&0xaabbccddu32.to_be_bytes());
    let mut dev = mock(&[updated.clone(), updated]);
    dev.set_addr(0xaabbccdd)?;
    dev.hand_shake()?;
    assert_eq!(&dev.into_inner().tx[18..22], &[0xaa, 0xbb, 0xcc, 0xdd]);
    let mut dev = mock(&[packet(7, &[1]), ack(&[])]);
    assert!(dev.set_addr(0x12345678).is_err());
    dev.hand_shake()?;
    Ok(())
}

#[test]
fn automatic() -> TestResult {
    let mut replies: Vec<_> = (1..=14).map(|n| ack(&[n, 0])).collect();
    replies.extend([
        ack(&[15, 0]),
        ack(&[1, 0, 0, 0, 0]),
        ack(&[2, 0, 0, 0, 0]),
        ack(&[3, 0, 0, 0, 99]),
    ]);
    let mut dev = mock(&replies);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let steps = Arc::clone(&seen);
    dev.set_progress(move |n| {
        if let Ok(mut v) = steps.lock() {
            v.push(n)
        }
    });
    assert_eq!(dev.auto_enroll(200, false, false, true, true)?, Some(0));
    assert!(seen.lock().map_err(|_| "lock")?.len() >= 14);
    assert_eq!(
        dev.auto_identify(3, 0, 200, true, 1)?,
        Hit { slot: 0, score: 99 }
    );
    let mut dev = mock(&[ack(&[]), ack(&[0, 2, 0, 98])]);
    assert_eq!(dev.auto_enroll(200, false, false, false, true)?, None);
    assert_eq!(dev.auto_identify(3, 0, 200, false, 1)?.slot, 2);
    for bad in [
        ack(&[15, 6]),
        [ack(&[1, 0]), ack(&[1, 0])].concat(),
        ack(&[0, 0]),
        ack(&[15]),
    ] {
        assert!(matches!(
            mock(&[bad]).auto_enroll(5, false, false, true, true),
            Err(Error::Protocol)
        ));
    }
    let mut dev = mock(&[ack(&[1, 0]), ack(&[])]);
    let stop = dev.cancel_handle();
    dev.set_progress(move |_| stop.request());
    assert!(matches!(
        dev.auto_enroll(4, false, false, true, true),
        Err(Error::Cancelled)
    ));
    assert!(matches!(dev.hand_shake(), Err(Error::Reconnect)));
    assert!(dev.into_inner().tx.ends_with(&packet(1, &[48])));
    Ok(())
}

#[test]
fn inventory() -> TestResult {
    let mut bits = [0; 32];
    bits[0] = 1;
    bits[24] = 128;
    let mut dev = mock(&[params(2), ack(&[0, 2]), ack(&bits)]);
    assert_eq!(dev.inventory()?.slots, [0, 199]);
    let mut dev = mock(&[params(2), ack(&[0, 1]), ack(&bits)]);
    assert!(matches!(dev.inventory(), Err(Error::Inconsistent)));
    Ok(())
}
