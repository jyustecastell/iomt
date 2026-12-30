// Fixed profile parser. Re-encoding checks canonical widths and constant fields.
use super::*;
use Issue::Invalid;
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let (p, q) = self.0.split_at_checked(n).ok_or(Invalid)?;
        self.0 = q;
        Ok(p)
    }
    fn head(&mut self, m: u8) -> Check<u64> {
        let a = self.take(1)?[0];
        require(a & 224 == m)?;
        match a & 31 {
            n @ 0..=23 => Ok(n as u64),
            n @ 24..=27 => Ok(self
                .take(1 << (n - 24))?
                .iter()
                .fold(0, |x, b| (x << 8) | *b as u64)),
            _ => Err(Invalid),
        }
    }
    fn num(&mut self) -> Check<u64> {
        self.head(0)
    }
    fn list(&mut self, n: u64) -> Check<()> {
        require(self.head(128)? == n)
    }
    fn blob(&mut self, m: u8) -> Check<&'a [u8]> {
        let n = self.head(m)?;
        self.take(n.try_into().map_err(|_| Invalid)?)
    }
    fn fixed<const N: usize>(&mut self) -> Check<[u8; N]> {
        self.blob(64)?.try_into().map_err(|_| Invalid)
    }
    fn state(&mut self) -> Check<State> {
        self.list(11)?;
        Ok(State {
            mode: self.num()?,
            period: self.num()?,
            due: self.num()?,
            sample: self.num()?,
            down: self.num()?,
            epoch: self.num()?,
            firmware: self.num()?,
            missing: self.num()?,
            alerts: self.num()?,
            unknown: self.num()? != 0,
            uncertain: self.num()? != 0,
        })
    }
    fn event(&mut self) -> Check<Event> {
        let n = self.head(128)?;
        require(n <= 5)?;
        let v = (0..n).map(|_| self.num()).collect::<Check<Vec<_>>>()?;
        Ok(match v[..] {
            [0, p] => Start(p),
            [1, i, v, 1, 100] => Read(i, v),
            [2, t, w] => Failed(t, w),
            [3] => Down,
            [4, i, t] => Up(i, t),
            [5, a, b, t, 1] => Rate(a, b, t),
            [6] => Pause,
            [7, t] => Resume(t),
            [8] => Error,
            [9, t] => Recover(t),
            [10, m, p] => Beat(m, p),
            [11, l] => Restart(l != 0),
            [12, a, b, 1] => Adjust(a, b),
            [13] => Loss,
            [14] => Close,
            [15, v] => Calibration(v),
            [16, v] => LowBattery(v),
            [17, v] => Firmware(v),
            [18, v] => Sync(v),
            [19] => Full,
            [20] => Shutdown,
            [21, t] => Boot(t),
            _ => return Err(Invalid),
        })
    }
    fn header(&mut self) -> Check<Header> {
        require(self.take(1)? == [0xd2])?;
        self.list(4)?;
        self.blob(64)?;
        require(self.take(1)? == [0xa0])?;
        let mut c = Cursor(self.blob(64)?);
        c.list(15)?;
        c.num()?;
        c.blob(96)?;
        c.blob(96)?;
        Ok(Header {
            id: c.fixed()?,
            seq: c.num()?,
            first: c.num()?,
            last: c.num()?,
            n: c.num()?,
            start: c.num()?,
            end: c.num()?,
            closed: c.num()?,
            root: c.fixed()?,
            prev: c.fixed()?,
            meta: c.fixed()?,
            uncertain: c.num()? != 0,
            sig: self.fixed()?,
        })
    }
}
impl Batch {
    pub fn parse(data: &[u8]) -> Check<Self> {
        let mut c = Cursor(data);
        c.list(3)?;
        let h = c.header()?;
        c.list(9)?;
        for _ in 0..2 {
            if c.0.first() == Some(&0xf6) {
                c.take(1)?;
            } else {
                c.num()?;
            }
        }
        c.num()?;
        c.num()?;
        let before = c.state()?;
        let after = c.state()?;
        c.blob(96)?;
        let reason = c.num()?;
        let salt = c.fixed()?;
        require(
            (1..=65536).contains(&h.n)
                && after
                    .sample
                    .checked_sub(before.sample)
                    .is_some_and(|n| n <= h.n),
        )?;
        c.list(h.n)?;
        let mut rows = vec![];
        for _ in 0..h.n {
            c.list(2)?;
            c.list(4)?;
            let h = Stamp {
                i: c.num()?,
                utc: c.num()?,
                epoch: c.num()?,
                mono: c.num()?,
            };
            c.list(2)?;
            rows.push(Record {
                h,
                e: c.event()?,
                salt: c.fixed()?,
            })
        }
        let x = Self {
            h,
            rows,
            before,
            after,
            reason,
            salt,
        };
        require(c.0.is_empty() && x.wire() == data)?;
        Ok(x)
    }
}
