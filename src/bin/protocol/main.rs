mod decode;
use std::ops::Range;
type Hash = [u8; 32];
type Id = [u8; 16];
type Sig = [u8; 64];
type Bytes = Vec<u8>;
mod edge;
mod experiment;
mod merkle;
mod query;
mod wire;
use edge::*;
use merkle::*;
use query::*;
use wire::*;
#[cfg(test)]
mod tests;
fn main() {
    experiment::run()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Start(u64),
    Read(u64, u64),
    Failed(u64, u64),
    Down,
    Up(u64, u64),
    Rate(u64, u64, u64),
    Pause,
    Resume(u64),
    Error,
    Recover(u64),
    Beat(u64, u64),
    Restart(bool),
    Adjust(u64, u64),
    Loss,
    Close,
    Calibration(u64),
    LowBattery(u64),
    Firmware(u64),
    Sync(u64),
    Full,
    Shutdown,
    Boot(u64),
}
use Event::*;
impl Event {
    fn wire(self) -> Bytes {
        let fields = match self {
            Start(p) => vec![0, p],
            Read(i, v) => vec![1, i, v, 1, 100],
            Failed(t, why) => vec![2, t, why],
            Down => vec![3],
            Up(i, t) => vec![4, i, t],
            Rate(old, new, phase) => vec![5, old, new, phase, 1],
            Pause => vec![6],
            Resume(t) => vec![7, t],
            Error => vec![8],
            Recover(t) => vec![9, t],
            Beat(mode, p) => vec![10, mode, p],
            Restart(loss) => vec![11, loss as u64],
            Adjust(old, new) => vec![12, old, new, 1],
            Loss => vec![13],
            Close => vec![14],
            Calibration(v) => vec![15, v],
            LowBattery(v) => vec![16, v],
            Firmware(v) => vec![17, v],
            Sync(v) => vec![18, v],
            Full => vec![19],
            Shutdown => vec![20],
            Boot(t) => vec![21, t],
        };
        arr(fields.into_iter().map(u).collect())
    }
}
#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct State {
    mode: u64,
    period: u64,
    due: u64,
    sample: u64,
    down: u64,
    epoch: u64,
    firmware: u64,
    missing: u64,
    alerts: u64,
    unknown: bool,
    uncertain: bool,
}
impl State {
    fn wire(self) -> Bytes {
        arr([
            self.mode,
            self.period,
            self.due,
            self.sample,
            self.down,
            self.epoch,
            self.firmware,
            self.missing,
            self.alerts,
            self.unknown as u64,
            self.uncertain as u64,
        ]
        .map(u)
        .to_vec())
    }
    // Phase is the first expected UTC instant. A zero period denotes opaque adaptive sampling.
    fn advance(&mut self, t: u64) {
        if self.mode == 1 && self.period > 0 && self.due < t {
            let n = (t - self.due).div_ceil(self.period);
            self.missing += n;
            self.due += n * self.period
        }
    }
    fn apply(&mut self, h: Stamp, e: Event) {
        let t = h.utc;
        if !matches!(e, Adjust(..) | Restart(_)) {
            self.advance(t)
        }
        match e {
            Start(p) if h.i == 0 => {
                self.mode = 1;
                self.period = p;
                self.due = t
            }
            Read(..) | Failed(..) => {
                if self.mode != 1 || (self.period != 0 && self.due != t) {
                    self.alerts += 1
                } else {
                    self.due = t + self.period
                }
                if let Read(i, _) = e {
                    if i != self.sample {
                        self.alerts += 1
                    }
                    self.sample += 1
                }
                if let Failed(at, _) = e {
                    if at != t {
                        self.alerts += 1
                    }
                }
            }
            Down if self.mode == 1 => {
                self.mode = 2;
                self.down = h.i
            }
            Up(i, d) if self.mode == 2 && i == self.down && d >= t => {
                self.mode = 1;
                self.due = d
            }
            Pause if self.mode == 1 => self.mode = 3,
            Error if self.mode == 1 => self.mode = 4,
            Resume(d) | Recover(d) | Boot(d)
                if d >= t
                    && matches!(
                        (self.mode, e),
                        (3, Resume(_)) | (4, Recover(_)) | (5, Boot(_))
                    ) =>
            {
                self.mode = 1;
                self.due = d
            }
            Rate(old, p, d) if old == self.period && d >= t => {
                self.period = p;
                self.due = d
            }
            Beat(m, p) if m == self.mode && p == self.period => (),
            Adjust(old, new) if new == t => {
                self.uncertain |= new < old;
                self.unknown = true;
                self.due = t
            }
            Restart(loss) => {
                self.epoch += 1;
                self.unknown |= loss;
                self.due = t
            }
            Full | Loss => self.unknown = true,
            Firmware(v) => self.firmware = v,
            LowBattery(_) | Calibration(_) | Sync(_) => (),
            Shutdown => self.mode = 5,
            Close => self.mode = 6,
            _ => self.alerts += 1,
        }
        self.unknown |= self.period == 0;
    }
}
#[derive(Clone, Copy, Debug)]
struct Stamp {
    i: u64,
    utc: u64,
    epoch: u64,
    mono: u64,
}
impl Stamp {
    fn wire(self) -> Bytes {
        arr([self.i, self.utc, self.epoch, self.mono].map(u).to_vec())
    }
    fn leaf(self, p: Hash) -> Hash {
        domain(0, arr(vec![self.wire(), b(&p)]))
    }
}
#[derive(Clone, Copy, Debug)]
struct Record {
    h: Stamp,
    e: Event,
    salt: Id,
}
impl Record {
    fn payload(self) -> Bytes {
        arr(vec![self.e.wire(), b(&self.salt)])
    }
    fn private(self) -> Hash {
        domain(3, self.payload())
    }
    fn leaf(self) -> Hash {
        self.h.leaf(self.private())
    }
    fn wire(self) -> Bytes {
        arr(vec![self.h.wire(), self.payload()])
    }
}
#[derive(Clone)]
struct Header {
    id: Id,
    seq: u64,
    first: u64,
    last: u64,
    n: u64,
    start: u64,
    end: u64,
    closed: u64,
    root: Hash,
    prev: Hash,
    meta: Hash,
    uncertain: bool,
    sig: Sig,
}
#[derive(Clone)]
struct Batch {
    h: Header,
    rows: Vec<Record>,
    before: State,
    after: State,
    salt: Id,
    reason: u64,
}
impl Batch {
    fn metadata(&self) -> Bytes {
        let a = self.before.sample;
        let z = self.after.sample;
        let n = z - a;
        let opt = |x| if n == 0 { vec![0xf6] } else { u(x) };
        arr(vec![
            opt(a),
            opt(z.saturating_sub(1)),
            u(n),
            u(self.h.n - n),
            self.before.wire(),
            self.after.wire(),
            txt("sim"),
            u(self.reason),
            b(&self.salt),
        ])
    }
    fn wire(&self) -> Bytes {
        arr(vec![
            self.h.wire(),
            self.metadata(),
            arr(self.rows.iter().map(|r| r.wire()).collect()),
        ])
    }
}
struct Sensor {
    key: Key,
    id: Id,
    limit: usize,
    ttl: u64,
    hb: u64,
    seq: u64,
    next: u64,
    prev: Hash,
    state: State,
    before: State,
    open: Vec<Record>,
    front: Frontier,
    pending: Vec<Batch>,
    now: u64,
    last: u64,
    first: u64,
    base: u64,
    offset: i128,
}
impl Sensor {
    fn new(limit: usize, ttl: u64, hb: u64) -> Self {
        assert!(limit > 0 && ttl > 0 && hb > 0);
        Self {
            key: Key(random()),
            id: random(),
            limit,
            ttl,
            hb,
            seq: 0,
            next: 0,
            prev: [0; 32],
            state: State::default(),
            before: State::default(),
            open: vec![],
            front: Frontier::default(),
            pending: vec![],
            now: 0,
            last: 0,
            first: 0,
            base: 0,
            offset: 0,
        }
    }
    fn utc(&self, t: u64) -> u64 {
        (t as i128 + self.offset).try_into().unwrap()
    }
    fn tick(&mut self, t: u64, capture: bool) {
        assert!(t >= self.now);
        self.now = t;
        while self.next > 0 && self.state.mode < 5 {
            let beat = self.last + self.hb;
            let close = if self.open.is_empty() {
                u64::MAX
            } else {
                self.first + self.ttl
            };
            if close <= t && close <= beat {
                self.flush(close, 1);
                continue;
            }
            if beat < t || (beat == t && !capture) {
                self.push(beat, Beat(self.state.mode, self.state.period));
                continue;
            }
            break;
        }
    }
    fn emit(&mut self, t: u64, e: Event) {
        assert!(self.state.mode != 6 && (self.next != 0 || matches!(e, Start(_))));
        self.tick(t, true);
        if matches!(e, Restart(_) | Adjust(..)) {
            self.flush(t, 3)
        }
        if matches!(e, Restart(_)) {
            self.base = t
        }
        if let Adjust(old, new) = e {
            assert_eq!(old, self.utc(t));
            self.offset = new as i128 - t as i128
        }
        self.push(t, e);
        if matches!(e, Close | Shutdown | Sync(_)) {
            self.flush(t, 4)
        }
    }
    fn read(&mut self, t: u64, v: u64) {
        self.emit(t, Read(self.state.sample, v))
    }
    fn push(&mut self, t: u64, e: Event) {
        if self.open.is_empty() {
            self.first = t;
            self.before = self.state
        }
        let h = Stamp {
            i: self.next,
            utc: self.utc(t),
            epoch: self.state.epoch + matches!(e, Restart(_)) as u64,
            mono: t - self.base,
        };
        let r = Record {
            h,
            e,
            salt: random(),
        };
        self.state.apply(h, e);
        self.front.push(r.leaf());
        self.open.push(r);
        self.last = t;
        self.next += 1;
        if self.open.len() == self.limit {
            self.flush(t, 0)
        }
    }
    fn flush(&mut self, t: u64, reason: u64) {
        if self.open.is_empty() {
            return;
        }
        let first = self.open[0].h;
        let last = self.open.last().unwrap().h;
        let h = Header {
            id: self.id,
            seq: self.seq,
            first: first.i,
            last: last.i,
            n: self.open.len() as u64,
            start: first.utc,
            end: last.utc,
            closed: self.utc(t),
            root: self.front.root(),
            prev: self.prev,
            meta: [0; 32],
            uncertain: self.state.uncertain,
            sig: [0; 64],
        };
        let mut batch = Batch {
            h,
            rows: std::mem::take(&mut self.open),
            before: self.before,
            after: self.state,
            salt: random(),
            reason,
        };
        batch.h.meta = domain(4, batch.metadata());
        batch.h.sig = self.key.sign(&batch.h.input());
        self.prev = batch.h.link();
        self.seq += 1;
        self.front = Frontier::default();
        self.pending.push(batch)
    }
}
