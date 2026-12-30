use super::*;
use std::path::Path;
use Issue::*;
// Compact signed device attestation, with issuer key pinned by the simulation.
pub struct Credential {
    pk: Hash,
    expires: u64,
    sig: Sig,
}
impl Credential {
    fn body(&self) -> Bytes {
        arr(vec![
            txt("MedicalDeviceCredential"),
            txt(DID),
            b(&self.pk),
            txt("HR-2027"),
            u(self.expires),
        ])
    }
    pub fn issue(issuer: &Key, pk: Hash, expires: u64) -> Self {
        let mut c = Self {
            pk,
            expires,
            sig: [0; 64],
        };
        c.sig = issuer.sign(&c.body());
        c
    }
}
pub struct Edge {
    pub log: Vec<Batch>,
    pub pk: Hash,
    pub id: Id,
    pub session: Id,
    pub phone: Key,
    pub vault: Hash,
}
pub struct Ack {
    pub link: Hash,
    pub sig: Sig,
}
fn receipt(session: Id, h: &Header) -> Bytes {
    arr(vec![
        txt("ACK"),
        b(&session),
        b(&h.id),
        u(h.seq),
        b(&h.link()),
    ])
}
impl Sensor {
    pub fn accept(&mut self, ack: &Ack, phone: Hash, session: Id) -> Check<()> {
        let h = &self.pending.first().ok_or(Invalid)?.h;
        require(ack.link == h.link() && valid(phone, &receipt(session, h), &ack.sig))?;
        self.pending.remove(0);
        Ok(())
    }
}
impl Edge {
    pub fn pair(sensor: &Sensor, c: &Credential, issuer: Hash, now: u64) -> Check<Self> {
        require(now < c.expires && valid(issuer, &c.body(), &c.sig))?;
        let session = random();
        let phone = Key(random());
        let challenge = arr(vec![
            txt("pair"),
            b(&sensor.id),
            b(&session),
            b(&phone.public()),
        ]);
        require(valid(c.pk, &challenge, &sensor.key.sign(&challenge)))?;
        Ok(Self {
            log: vec![],
            pk: c.pk,
            id: sensor.id,
            session,
            phone,
            vault: random(),
        })
    }
    pub fn check(&self, x: &Batch) -> Check<()> {
        let h = &x.h;
        let prev = self.log.last();
        h.check(self.id, self.pk, prev.map(|p| &p.h))?;
        require(
            h.seq == self.log.len() as u64
                && h.n == x.rows.len() as u64
                && x.before == prev.map(|p| p.after).unwrap_or_default(),
        )?;
        let mut s = x.before;
        let mut last = prev.and_then(|p| p.rows.last()).map(|r| r.h);
        let mut leaves = vec![];
        for (k, r) in x.rows.iter().enumerate() {
            require(
                r.h.i == h.first + k as u64
                    && (r.h.i == 0) == matches!(r.e, Start(_))
                    && s.mode != 6,
            )?;
            if let Some(l) = last {
                require(
                    (r.h.utc >= l.utc || matches!(r.e, Adjust(..)))
                        && (r.h.mono >= l.mono || matches!(r.e, Restart(_))),
                )?
            }
            s.apply(r.h, r.e);
            require(r.h.epoch == s.epoch)?;
            last = Some(r.h);
            leaves.push(r.leaf());
        }
        require(
            s == x.after
                && h.uncertain == s.uncertain
                && h.start == x.rows[0].h.utc
                && h.end == last.unwrap().utc
                && h.root == tree(&leaves).last().unwrap()[0]
                && h.meta == domain(4, x.metadata()),
        )
    }
    pub fn receive(&mut self, x: &Batch, dir: &Path) -> Check<Ack> {
        use std::io::Write;
        let h = &x.h;
        let next = self.log.len() as u64;
        if h.seq > next {
            return Err(Missing(next));
        }
        let path = dir.join(format!(
            "{:032x}-{}.bin",
            u128::from_be_bytes(self.id),
            h.seq
        ));
        if h.seq < next {
            if self.log[h.seq as usize].wire() != x.wire() {
                return Err(Conflict);
            }
            let data = std::fs::read(path).map_err(|_| Storage)?;
            require(crypt(self.vault, &data, false) == Some(x.wire()))?;
        } else {
            self.check(x)?;
            let bytes = crypt(self.vault, &x.wire(), true).ok_or(Storage)?;
            let temp = path.with_extension("tmp");
            let save = || -> std::io::Result<()> {
                let mut f = std::fs::File::create_new(&temp)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                std::fs::rename(&temp, &path)?;
                std::fs::File::open(dir)?.sync_all()
            };
            save().map_err(|_| Storage)?;
            self.log.push(x.clone())
        }
        Ok(Ack {
            link: h.link(),
            sig: self.phone.sign(&receipt(self.session, h)),
        })
    }
}
#[derive(Clone)]
pub struct Fragment {
    pub id: Id,
    pub seq: u64,
    pub transfer: Id,
    pub index: usize,
    pub count: usize,
    pub bytes: Bytes,
}
pub fn split(x: &Batch, key: Hash) -> Vec<Fragment> {
    let wire = crypt(key, &x.wire(), true).unwrap();
    let transfer = random();
    wire.chunks(180)
        .enumerate()
        .map(|(index, c)| Fragment {
            id: x.h.id,
            seq: x.h.seq,
            transfer,
            index,
            count: wire.len().div_ceil(180),
            bytes: c.to_vec(),
        })
        .collect()
}
pub fn join(v: &[Fragment], id: Id, seq: u64, key: Hash) -> Check<Bytes> {
    let f = v.first().ok_or(Invalid)?;
    require(v.len() == f.count && f.count <= 65536)?;
    let mut slots = vec![None; v.len()];
    for p in v {
        require(
            p.id == id
                && p.seq == seq
                && p.transfer == f.transfer
                && p.count == f.count
                && p.index < v.len()
                && slots[p.index].is_none()
                && p.bytes.len() <= 180,
        )?;
        slots[p.index] = Some(p.bytes.as_slice())
    }
    crypt(
        key,
        &slots.into_iter().flatten().collect::<Vec<_>>().concat(),
        false,
    )
    .ok_or(Invalid)
}

// Requires the verified private prefix. The clinician cannot infer it from hidden boundaries.
#[derive(Debug, PartialEq)]
pub struct Coverage {
    pub attempts: u64,
    pub missing: u64,
    pub alerts: u64,
    pub unknown: bool,
}
impl Edge {
    pub fn coverage(&self, q: Range<u64>) -> Check<Coverage> {
        require(!q.is_empty())?;
        if self.log.last().is_some_and(|x| x.h.uncertain) {
            return Err(Clock);
        }
        let mut rows = self.log.iter().flat_map(|x| &x.rows).peekable();
        if rows.peek().is_none_or(|r| r.h.utc >= q.start) {
            return Err(Pending(None));
        }
        let mut s = State::default();
        while let Some(r) = rows.next_if(|r| r.h.utc < q.start) {
            s.apply(r.h, r.e)
        }
        s.advance(q.start);
        let before = s;
        let mut attempts = 0;
        while let Some(r) = rows.next_if(|r| r.h.utc < q.end) {
            s.apply(r.h, r.e);
            attempts += matches!(r.e, Read(..) | Failed(..)) as u64;
        }
        if rows.peek().is_none() {
            return Err(Pending(self.log.last().map(|x| x.h.end)));
        }
        s.advance(q.end);
        Ok(Coverage {
            attempts,
            missing: s.missing - before.missing,
            alerts: s.alerts - before.alerts,
            unknown: s.unknown || before.alerts != 0,
        })
    }
}
