use crate::{Error, Hit, Parameters, Result, R503};
use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub parameters: Parameters,
    pub slots: Vec<u16>,
}

impl<T: Read + Write> R503<T> {
    pub fn inventory(&mut self) -> Result<Inventory> {
        let parameters = self.read_sys_para()?;
        if !(1..=1024).contains(&parameters.capacity) {
            return self.invalid();
        }
        let count = self.valid_template_num()?;
        let mut slots = Vec::new();
        for start in (0..parameters.capacity).step_by(256) {
            let bits = self.read_index_table((start / 256) as u8)?;
            for i in 0..(parameters.capacity - start).min(256) {
                if bits[usize::from(i / 8)] & (1 << (i % 8)) != 0 {
                    slots.push(start + i)
                }
            }
        }
        if slots.len() != usize::from(count) {
            return Err(Error::Inconsistent);
        }
        Ok(Inventory { parameters, slots })
    }

    pub fn identify(&mut self) -> Result<Hit> {
        let inv = self.inventory()?;
        if inv.slots.is_empty() {
            return Err(Error::Empty);
        }
        let start = Instant::now();
        let mut free = 0;
        while start.elapsed() < Duration::from_secs(12) {
            std::thread::sleep(Duration::from_millis(75));
            match self.get_image_ex() {
                Err(Error::Sensor { ack: 2, .. }) => {
                    free += 1;
                    continue;
                }
                Err(Error::Sensor { ack: 3 | 7, .. }) if free < 3 => {
                    free = 0;
                    continue;
                }
                Err(e) => return Err(e),
                Ok(()) if free < 3 => {
                    free = 0;
                    continue;
                }
                Ok(()) => {}
            }
            self.gen_char(1)?;
            let hit = self.search(1, 0, inv.parameters.capacity)?;
            return if inv.slots.contains(&hit.slot) {
                Ok(hit)
            } else {
                Err(Error::Inconsistent)
            };
        }
        Err(Error::Timeout)
    }

    fn automatic(&mut self, cmd: u8, args: [u8; 5]) -> Result<Vec<u8>> {
        self.cancel.0.store(false, Ordering::Release);
        self.send_packet(1, &[cmd, args[0], args[1], args[2], args[3], args[4]])?;
        self.automatic_active = true;
        let result = self.read_steps(cmd, args);
        self.automatic_active = false;
        result
    }

    fn read_steps(&mut self, cmd: u8, args: [u8; 5]) -> Result<Vec<u8>> {
        let progress = args[3] != 0;
        let timeout = Duration::from_secs(if progress { 18 } else { 95 });
        let mut last = 0;
        loop {
            let b = self.ack(cmd, timeout, self.address)?;
            if cmd == 49 {
                if !progress && b.is_empty() {
                    return Ok(b);
                }
                if b.len() != 2 || b[0] <= last || b[0] > 15 {
                    return self.invalid();
                }
                if b[0] == 15 {
                    if b[1] >= 200 || (args[0] < 200 && b[1] != args[0]) {
                        return self.invalid();
                    }
                    return Ok(vec![b[1]]);
                }
            } else {
                if !progress && b.len() == 4 {
                    return Ok(b);
                }
                if b.len() != 5 || !(1..=3).contains(&b[0]) {
                    return self.invalid();
                }
                if b[0] == 3 {
                    return Ok(b[1..].to_vec());
                }
            }
            last = b[0];
            if let Some(callback) = self.progress.as_mut() {
                callback(last)
            }
        }
    }

    pub fn auto_enroll(
        &mut self,
        slot: u8,
        overwrite: bool,
        duplicate: bool,
        progress: bool,
        lift: bool,
    ) -> Result<Option<u8>> {
        let args = [
            slot,
            overwrite.into(),
            duplicate.into(),
            progress.into(),
            lift.into(),
        ];
        let b = self.automatic(49, args)?;
        Ok(b.first().copied().or((slot < 200).then_some(slot)))
    }

    pub fn auto_identify(
        &mut self,
        level: u8,
        start: u8,
        count: u8,
        progress: bool,
        attempts: u8,
    ) -> Result<Hit> {
        if !(1..=5).contains(&level) || count == 0 || u16::from(start) + u16::from(count) > 200 {
            return Err(Error::InvalidArgument);
        }
        let b = self.automatic(50, [level, start, count, progress.into(), attempts])?;
        self.decode_hit(&b, u16::from(start), u16::from(count))
    }
}
