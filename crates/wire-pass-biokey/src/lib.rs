mod commands;
mod workflows;

use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub use commands::{Hit, Parameters};
pub use workflows::Inventory;

pub const DEFAULT_ADDRESS: u32 = u32::MAX;
pub const DEFAULT_BAUD: u32 = 57600;
const PACKET_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TRANSFER: usize = 4 << 20;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("R503 command 0x{command:02X}, ACK 0x{ack:02X}")]
    Sensor {
        command: u8,
        ack: u8,
        details: Vec<u8>,
    },
    #[error("invalid R503 argument")]
    InvalidArgument,
    #[error("invalid R503 response")]
    Protocol,
    #[error("R503 timed out")]
    Timeout,
    #[error("reopen the R503 connection")]
    Reconnect,
    #[error("R503 operation cancelled")]
    Cancelled,
    #[error("inconsistent R503 inventory")]
    Inconsistent,
    #[error("empty R503 inventory")]
    Empty,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Serial(#[from] serialport::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct CancelHandle(Arc<AtomicBool>);

impl CancelHandle {
    pub fn request(&self) {
        self.0.store(true, Ordering::Release)
    }
}

pub struct R503<T = Box<dyn serialport::SerialPort>> {
    port: T,
    address: u32,
    packet_size: usize,
    lost: bool,
    automatic_active: bool,
    cancel: CancelHandle,
    progress: Option<Box<dyn FnMut(u8) + Send>>,
}

fn checksum(body: &[u8]) -> u16 {
    body.iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)))
}

pub fn frame(kind: u8, body: &[u8], address: u32) -> Result<Vec<u8>> {
    if body.len() > 256 {
        return Err(Error::InvalidArgument);
    }
    let mut buf = Vec::with_capacity(11 + body.len());
    buf.extend_from_slice(&[239, 1]);
    buf.extend_from_slice(&address.to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    buf.extend_from_slice(body);
    buf.extend_from_slice(&checksum(&buf[6..]).to_be_bytes());
    Ok(buf)
}

impl R503 {
    pub fn open(path: &str) -> Result<Self> {
        Self::open_at(path, DEFAULT_BAUD, DEFAULT_ADDRESS)
    }

    pub fn open_at(path: &str, baud: u32, address: u32) -> Result<Self> {
        if path.is_empty() || (baud == 0 && !cfg!(target_os = "macos")) {
            return Err(Error::InvalidArgument);
        }
        let port = serialport::new(path, baud)
            .data_bits(serialport::DataBits::Eight)
            .parity(serialport::Parity::None)
            .stop_bits(serialport::StopBits::One)
            .flow_control(serialport::FlowControl::None)
            .timeout(Duration::from_millis(100))
            .dtr_on_open(true)
            .open()?;
        Ok(Self::new_at(port, address))
    }
}

impl<T: Read + Write> R503<T> {
    pub fn new(port: T) -> Self {
        Self::new_at(port, DEFAULT_ADDRESS)
    }
    pub fn new_at(port: T, address: u32) -> Self {
        Self {
            port,
            address,
            packet_size: 128,
            lost: false,
            automatic_active: false,
            cancel: CancelHandle::default(),
            progress: None,
        }
    }
    pub fn into_inner(self) -> T {
        self.port
    }

    pub fn set_progress(&mut self, progress: impl FnMut(u8) + Send + 'static) {
        self.progress = Some(Box::new(progress));
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    fn invalid<V>(&mut self) -> Result<V> {
        self.lost = true;
        Err(Error::Protocol)
    }

    pub fn send_packet(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        if self.lost {
            return Err(Error::Reconnect);
        }
        let buf = frame(kind, data, self.address)?;
        if let Err(e) = self.port.write_all(&buf).and_then(|_| self.port.flush()) {
            self.lost = true;
            return Err(e.into());
        }
        Ok(())
    }

    fn read_until(&mut self, mut data: &mut [u8], end: Instant) -> Result<()> {
        while !data.is_empty() {
            if self.automatic_active && self.cancel.0.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            if Instant::now() >= end {
                return Err(Error::Timeout);
            }
            match self.port.read(data) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(n) => data = &mut data[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn receive(&mut self, end: Instant, alternate: u32) -> Result<Packet> {
        let mut sync = 0u16;
        let mut h = [0u8; 7];
        while sync != 0xef01 {
            self.read_until(&mut h[..1], end)?;
            sync = (sync << 8) | u16::from(h[0]);
        }
        self.read_until(&mut h, end)?;
        let addr = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        let kind = h[4];
        let len = usize::from(u16::from_be_bytes([h[5], h[6]]));
        if (addr != self.address && addr != alternate)
            || !matches!(kind, 2 | 7 | 8)
            || !(2..=258).contains(&len)
        {
            return Err(Error::Protocol);
        }
        let mut data = vec![0; len - 2];
        self.read_until(&mut data, end)?;
        let mut sum = [0; 2];
        self.read_until(&mut sum, end)?;
        if checksum(&h[4..]).wrapping_add(checksum(&data)) != u16::from_be_bytes(sum) {
            return Err(Error::Protocol);
        }
        Ok(Packet { kind, data })
    }

    fn read_checked(&mut self, timeout: Duration, alternate: u32) -> Result<Packet> {
        if self.lost {
            return Err(Error::Reconnect);
        }
        let end = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument)?;
        let result = self.receive(end, alternate);
        if result.is_err() {
            if self.automatic_active && matches!(result, Err(Error::Cancelled | Error::Timeout)) {
                self.send_packet(1, &[48])?;
            }
            self.lost = true;
        }
        result
    }

    pub fn read_packet(&mut self, timeout: Duration) -> Result<Packet> {
        if timeout.is_zero() {
            return Err(Error::InvalidArgument);
        }
        self.read_checked(timeout, self.address)
    }

    fn ack(&mut self, command: u8, timeout: Duration, alternate: u32) -> Result<Vec<u8>> {
        let mut packet = self.read_checked(timeout, alternate)?;
        if packet.kind != 7 || packet.data.is_empty() {
            return self.invalid();
        }
        let ack = packet.data.remove(0);
        if ack != 0 {
            return Err(Error::Sensor {
                command,
                ack,
                details: packet.data,
            });
        }
        Ok(packet.data)
    }

    pub fn command(&mut self, command: u8, args: &[u8]) -> Result<Vec<u8>> {
        if args.len() > 255 {
            return Err(Error::InvalidArgument);
        }
        let timeout = match command {
            4 => Duration::from_secs(5),
            5 => Duration::from_secs(6),
            13 => Duration::from_secs(15),
            _ => PACKET_TIMEOUT,
        };
        self.send_packet(1, &[&[command][..], args].concat())?;
        self.ack(command, timeout, self.address)
    }

    pub fn upload(&mut self, command: u8, args: &[u8]) -> Result<Vec<u8>> {
        self.command(command, args)?;
        let mut data = Vec::new();
        loop {
            let chunk = self.read_packet(PACKET_TIMEOUT)?;
            if !matches!(chunk.kind, 2 | 8)
                || chunk.data.is_empty()
                || chunk.data.len() > self.packet_size
                || data.len() + chunk.data.len() > MAX_TRANSFER
            {
                return self.invalid();
            }
            data.extend_from_slice(&chunk.data);
            if chunk.kind == 8 {
                return Ok(data);
            }
        }
    }

    pub fn download(&mut self, command: u8, args: &[u8], data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > MAX_TRANSFER {
            return Err(Error::InvalidArgument);
        }
        self.command(command, args)?;
        let mut chunks = data.chunks(self.packet_size).peekable();
        while let Some(chunk) = chunks.next() {
            self.send_packet(if chunks.peek().is_some() { 2 } else { 8 }, chunk)?;
        }
        Ok(())
    }
}
