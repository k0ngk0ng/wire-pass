use crate::{Error, Result, PACKET_TIMEOUT, R503};
use std::io::{Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub status: u16,
    pub system_id: u16,
    pub capacity: u16,
    pub security: u16,
    pub address: u32,
    pub packet_size: usize,
    pub baud_rate: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub slot: u16,
    pub score: u16,
}

fn buffer(id: u8) -> Result<u8> {
    if (1..=6).contains(&id) {
        Ok(id)
    } else {
        Err(Error::InvalidArgument)
    }
}

fn range(start: u16, count: u16) -> Result<[u8; 4]> {
    if count == 0 || start.checked_add(count - 1).is_none() {
        return Err(Error::InvalidArgument);
    }
    let [a, b] = start.to_be_bytes();
    let [c, d] = count.to_be_bytes();
    Ok([a, b, c, d])
}

impl<T: Read + Write> R503<T> {
    fn fixed<const N: usize>(&mut self, cmd: u8, args: &[u8]) -> Result<[u8; N]> {
        match self.command(cmd, args)?.try_into() {
            Ok(data) => Ok(data),
            Err(_) => self.invalid(),
        }
    }

    pub fn get_image(&mut self) -> Result<()> {
        self.command(1, &[]).map(drop)
    }
    pub fn gen_char(&mut self, buf: u8) -> Result<()> {
        self.command(2, &[buffer(buf)?]).map(drop)
    }
    pub fn match_score(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed(3, &[])?))
    }

    pub(super) fn decode_hit(&mut self, b: &[u8], start: u16, count: u16) -> Result<Hit> {
        let &[a, b, c, d] = b else {
            return self.invalid();
        };
        let slot = u16::from_be_bytes([a, b]);
        if slot < start || slot - start >= count {
            return self.invalid();
        }
        Ok(Hit {
            slot,
            score: u16::from_be_bytes([c, d]),
        })
    }

    pub fn search(&mut self, buf: u8, start: u16, count: u16) -> Result<Hit> {
        let [a, b, c, d] = range(start, count)?;
        let data = self.command(4, &[buffer(buf)?, a, b, c, d])?;
        self.decode_hit(&data, start, count)
    }

    pub fn reg_model(&mut self) -> Result<()> {
        self.command(5, &[]).map(drop)
    }

    pub fn store_char(&mut self, buf: u8, slot: u16) -> Result<()> {
        let [a, b] = slot.to_be_bytes();
        self.command(6, &[buffer(buf)?, a, b]).map(drop)
    }
    pub fn load_char(&mut self, buf: u8, slot: u16) -> Result<()> {
        let [a, b] = slot.to_be_bytes();
        self.command(7, &[buffer(buf)?, a, b]).map(drop)
    }
    pub fn up_char(&mut self, buf: u8) -> Result<Vec<u8>> {
        self.upload(8, &[buffer(buf)?])
    }
    pub fn down_char(&mut self, buf: u8, data: &[u8]) -> Result<()> {
        self.download(9, &[buffer(buf)?], data)
    }
    pub fn up_image(&mut self) -> Result<Vec<u8>> {
        self.upload(10, &[])
    }
    pub fn down_image(&mut self, data: &[u8]) -> Result<()> {
        self.download(11, &[], data)
    }
    pub fn delete_char(&mut self, first: u16, count: u16) -> Result<()> {
        self.command(12, &range(first, count)?).map(drop)
    }
    pub fn empty(&mut self) -> Result<()> {
        self.command(13, &[]).map(drop)
    }

    pub fn set_sys_para(&mut self, key: u8, value: u8) -> Result<()> {
        if !matches!(
            (key, value),
            (4, 1 | 2 | 4 | 6 | 12) | (5, 1..=5) | (6, 0..=3)
        ) {
            return Err(Error::InvalidArgument);
        }
        self.command(14, &[key, value]).map(drop)
    }

    pub fn read_sys_para(&mut self) -> Result<Parameters> {
        let data = self.fixed::<16>(15, &[])?;
        let word = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]);
        let code = word(12);
        if code > 3 {
            return self.invalid();
        }
        self.packet_size = 32 << code;
        Ok(Parameters {
            status: word(0),
            system_id: word(2),
            capacity: word(4),
            security: word(6),
            address: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            packet_size: self.packet_size,
            baud_rate: u32::from(word(14)) * 9600,
        })
    }

    pub fn set_pwd(&mut self, pwd: u32) -> Result<()> {
        self.command(18, &pwd.to_be_bytes()).map(drop)
    }
    pub fn vfy_pwd(&mut self, pwd: u32) -> Result<()> {
        self.command(19, &pwd.to_be_bytes()).map(drop)
    }
    pub fn get_random_code(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed(20, &[])?))
    }

    pub fn set_addr(&mut self, address: u32) -> Result<()> {
        let [a, b, c, d] = address.to_be_bytes();
        self.send_packet(1, &[21, a, b, c, d])?;
        self.ack(21, PACKET_TIMEOUT, address)?;
        self.address = address;
        Ok(())
    }

    pub fn read_inf_page(&mut self) -> Result<Vec<u8>> {
        self.upload(22, &[])
    }
    pub fn write_notepad(&mut self, page: u8, data: &[u8]) -> Result<()> {
        if page >= 16 || data.len() != 32 {
            return Err(Error::InvalidArgument);
        }
        self.command(24, &[&[page][..], data].concat()).map(drop)
    }
    pub fn read_notepad(&mut self, page: u8) -> Result<[u8; 32]> {
        if page >= 16 {
            return Err(Error::InvalidArgument);
        }
        self.fixed(25, &[page])
    }
    pub fn valid_template_num(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed(29, &[])?))
    }
    pub fn read_index_table(&mut self, page: u8) -> Result<[u8; 32]> {
        if page >= 4 {
            return Err(Error::InvalidArgument);
        }
        self.fixed(31, &[page])
    }
    pub fn get_image_ex(&mut self) -> Result<()> {
        self.command(40, &[]).map(drop)
    }
    pub fn cancel(&mut self) -> Result<()> {
        self.command(48, &[]).map(drop)
    }
    pub fn hand_shake(&mut self) -> Result<()> {
        self.command(64, &[]).map(drop)
    }
    pub fn check_sensor(&mut self) -> Result<()> {
        self.command(54, &[]).map(drop)
    }
    pub fn get_alg_ver(&mut self) -> Result<Vec<u8>> {
        self.command(57, &[])
    }
    pub fn get_fw_ver(&mut self) -> Result<Vec<u8>> {
        self.command(58, &[])
    }
    pub fn read_prod_info(&mut self) -> Result<Vec<u8>> {
        self.command(60, &[])
    }
    pub fn soft_rst(&mut self) -> Result<()> {
        self.command(61, &[]).map(drop)
    }
    pub fn aura_led_config(&mut self, mode: u8, speed: u8, color: u8, cycles: u8) -> Result<()> {
        self.command(53, &[mode, speed, color, cycles]).map(drop)
    }
}
