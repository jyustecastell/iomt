use super::*;
#[derive(Debug, PartialEq)]
pub enum Issue {
    Invalid,
    Pending(Option<u64>),
    Clock,
    Missing(u64),
    Conflict,
    Storage,
}
use Issue::*;
pub type Check<T> = Result<T, Issue>;
pub fn require(ok: bool) -> Check<()> {
    if ok {
        Ok(())
    } else {
        Err(Invalid)
    }
}
impl Header {
    pub fn check(&self, id: Id, pk: Hash, prev: Option<&Header>) -> Check<()> {
        require(
            self.id == id
                && self.n > 0
                && self.last.checked_sub(self.first) == Some(self.n - 1)
                && (self.seq != 0 || (self.first == 0 && self.prev == [0; 32]))
                && self.start <= self.end
                && self.end <= self.closed
                && valid(pk, &self.input(), &self.sig),
        )?;
        if let Some(p) = prev {
            require(
                p.seq.checked_add(1) == Some(self.seq)
                    && p.last.checked_add(1) == Some(self.first)
                    && p.link() == self.prev
                    && (self.uncertain || p.end <= self.start),
            )?
        }
        Ok(())
    }
}
#[derive(Clone)]
pub enum Disclosure {
    Open(Record),
    Hidden(Stamp, Hash),
}
impl Disclosure {
    fn stamp(&self) -> Stamp {
        match self {
            Self::Open(r) => r.h,
            Self::Hidden(h, _) => *h,
        }
    }
    fn leaf(&self) -> Hash {
        match self {
            Self::Open(r) => r.leaf(),
            Self::Hidden(h, p) => h.leaf(*p),
        }
    }
    fn wire(&self) -> Bytes {
        match self {
            Self::Open(r) => r.wire(),
            Self::Hidden(h, p) => arr(vec![h.wire(), b(p)]),
        }
    }
}
#[derive(Clone)]
pub struct Part {
    pub h: Header,
    pub items: Vec<Disclosure>,
    pub path: Vec<Hash>,
}
pub fn size(parts: &[Part]) -> usize {
    arr(parts
        .iter()
        .map(|p| {
            arr(vec![
                p.h.wire(),
                arr(p.items.iter().map(Disclosure::wire).collect()),
                arr(p.path.iter().map(|h| b(h)).collect()),
            ])
        })
        .collect())
    .len()
}
pub fn present(log: &[Batch], q: Range<u64>) -> Check<Vec<Part>> {
    require(!q.is_empty())?;
    if log.iter().any(|x| x.h.uncertain) {
        return Err(Clock);
    }
    let left = log
        .iter()
        .rposition(|x| x.h.start < q.start)
        .ok_or(Pending(None))?;
    let right = log
        .iter()
        .position(|x| x.h.end >= q.end)
        .ok_or_else(|| Pending(log.last().map(|x| x.h.end)))?;
    require(left <= right)?;
    let mut out = vec![];
    for x in &log[left..=right] {
        let mut p = Part {
            h: x.h.clone(),
            items: vec![],
            path: vec![],
        };
        if x.h.end >= q.start && x.h.start < q.end {
            let lo = x
                .rows
                .partition_point(|r| r.h.utc < q.start)
                .saturating_sub(1);
            let hi = (x.rows.partition_point(|r| r.h.utc < q.end) + 1).min(x.rows.len());
            p.items = x.rows[lo..hi]
                .iter()
                .map(|r| {
                    if q.contains(&r.h.utc) {
                        Disclosure::Open(*r)
                    } else {
                        Disclosure::Hidden(r.h, r.private())
                    }
                })
                .collect();
            p.path = proof(
                &tree(&x.rows.iter().map(|r| r.leaf()).collect::<Vec<_>>()),
                lo..hi,
            )
        }
        out.push(p)
    }
    Ok(out)
}
// No access to the sensor key, private metadata or mobile archive.
pub fn verify(parts: &[Part], q: Range<u64>, id: Id, pk: Hash) -> Check<Vec<Record>> {
    require(!q.is_empty() && !parts.is_empty())?;
    let mut out = vec![];
    let mut left = false;
    let mut right = false;
    let mut time = None;
    for (j, p) in parts.iter().enumerate() {
        let h = &p.h;
        let first = j == 0;
        let last = j + 1 == parts.len();
        h.check(id, pk, j.checked_sub(1).map(|i| &parts[i].h))?;
        if h.uncertain {
            return Err(Clock);
        }
        if p.items.is_empty() {
            require(p.path.is_empty())?;
            if first && h.end < q.start {
                left = true
            } else if last && h.start >= q.end {
                right = true
            } else {
                return Err(Invalid);
            }
            continue;
        }
        let i = p.items[0].stamp().i;
        let lo = usize::try_from(i.checked_sub(h.first).ok_or(Invalid)?).map_err(|_| Invalid)?;
        let hi = lo.checked_add(p.items.len()).ok_or(Invalid)?;
        let n = usize::try_from(h.n).map_err(|_| Invalid)?;
        require((first || lo == 0) && (last || hi == n) && hi <= n)?;
        let leaves = p.items.iter().map(Disclosure::leaf).collect::<Vec<_>>();
        require(restore(n, lo..hi, &leaves, &p.path) == Some(h.root))?;
        for (k, item) in p.items.iter().enumerate() {
            let s = item.stamp();
            let t = s.utc;
            require(
                i.checked_add(k as u64) == Some(s.i)
                    && (h.start..=h.end).contains(&t)
                    && time.is_none_or(|v| t >= v),
            )?;
            time = Some(t);
            match item {
                Disclosure::Open(r) => {
                    require(q.contains(&t))?;
                    out.push(*r)
                }
                Disclosure::Hidden(..) if first && k == 0 && t < q.start => left = true,
                Disclosure::Hidden(..) if last && k + 1 == p.items.len() && t >= q.end => {
                    right = true
                }
                _ => return Err(Invalid),
            }
        }
    }
    require(left && right)?;
    Ok(out)
}
