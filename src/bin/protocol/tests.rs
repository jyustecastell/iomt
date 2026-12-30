use super::*;
use experiment::*;
use Issue::*;
fn series(n: usize) -> Sensor {
    let mut s = Sensor::new(n, 300000, 60000);
    s.emit(0, Start(10));
    for t in (0..100).step_by(10) {
        s.read(t, 75)
    }
    s.emit(100, Close);
    s
}
#[test]
fn e1_fixed_and_incremental() {
    for n in 1..=33 {
        let mut f = Frontier::default();
        let v = (0..n).map(|_| random()).collect::<Vec<Hash>>();
        for h in &v {
            f.push(*h)
        }
        assert_eq!(f.root(), tree(&v).last().unwrap()[0])
    }
    for hz in [1, 10, 50, 100, 250] {
        let mut s = Sensor::new(1000, 300000, 60000);
        s.emit(0, Start(1000 / hz));
        for i in 0..hz {
            s.read(i * 1000 / hz, 72)
        }
        s.emit(1000, Close);
        assert_eq!(
            (s.state.sample, s.state.missing, s.state.alerts),
            (hz, 0, 0)
        )
    }
}
#[test]
fn e2_variable() {
    let s = hour();
    let mut e = pair(&s);
    for x in &s.pending {
        let y = Batch::parse(&x.wire()).unwrap();
        e.check(&y).unwrap();
        e.log.push(y)
    }
    let q = 1000..3601000;
    let p = present(&e.log, q.clone()).unwrap();
    let r = verify(&p, q, s.id, e.pk).unwrap();
    assert_eq!(r.iter().filter(|x| matches!(x.e, Read(..))).count(), 3885);
    assert_eq!(r.iter().filter(|x| matches!(x.e, Failed(..))).count(), 15);
    assert_eq!((s.state.missing, s.state.alerts), (0, 0))
}
#[test]
fn e3_disconnected_and_empty() {
    let mut s = Sensor::new(1000, 300000, 60000);
    s.emit(0, Start(1000));
    s.read(0, 72);
    s.read(1000, 72);
    s.emit(2000, Down);
    s.emit(302000, Up(3, 303000));
    s.emit(303000, Close);
    for (q, n) in [(60000..240000, 3), (70000..110000, 0)] {
        let p = present(&s.pending, q.clone()).unwrap();
        let r = verify(&p, q, s.id, s.key.public()).unwrap();
        assert_eq!(r.len(), n);
        assert!(r.iter().all(|x| matches!(x.e, Beat(2, _))))
    }
}
#[test]
fn e4_signed_but_inconsistent() {
    let mut s = Sensor::new(100, 300000, 60000);
    s.emit(0, Start(10));
    s.emit(0, Error);
    s.read(10, 72);
    s.emit(20, Recover(20));
    s.emit(30, Close);
    pair(&s).check(&s.pending[0]).unwrap();
    assert_eq!((s.state.missing, s.state.alerts), (1, 1))
}
#[test]
fn e5_pause_and_priority() {
    let mut s = Sensor::new(100, 30, 10);
    s.emit(0, Start(10));
    s.read(0, 72);
    s.read(10, 73);
    s.emit(20, Pause);
    s.tick(30, false);
    assert_eq!(s.pending[0].rows.len(), 4);
    assert_eq!(s.pending[0].h.closed, 30);
    assert_eq!(s.open[0].e, Beat(3, 10));
    s.emit(40, Resume(40));
    s.read(40, 72);
    assert_eq!(s.state.missing, 0)
}
#[test]
fn e6_restart() {
    let mut s = Sensor::new(100, 300000, 60000);
    s.emit(0, Start(10));
    s.read(0, 72);
    s.emit(50, Restart(true));
    s.read(50, 73);
    s.emit(60, Close);
    let mut e = pair(&s);
    for x in &s.pending {
        e.check(x).unwrap();
        e.log.push(x.clone())
    }
    assert!(s.state.unknown);
    assert_eq!(e.log[1].rows[0].h.epoch, 1);
    assert_eq!(e.log[1].rows[0].h.mono, 0)
}
#[test]
fn e7_clock() {
    let mut s = Sensor::new(100, 300000, 60000);
    s.emit(100, Start(10));
    s.emit(110, Adjust(110, 10));
    s.emit(120, Close);
    assert!(matches!(present(&s.pending, 11..20), Err(Clock)))
}
#[test]
fn e8_e9_transfer_storage_ack() {
    let mut s = series(4);
    let mut e = pair(&s);
    let dir = std::env::temp_dir().join(format!("test-{:032x}", u128::from_be_bytes(s.id)));
    let x = &s.pending[0];
    let key = random();
    let mut v = split(x, key);
    v.reverse();
    assert!(join(&v[1..], s.id, 0, key).is_err());
    assert_eq!(join(&v, s.id, 0, key).unwrap(), x.wire());
    v[0].bytes[0] ^= 1;
    assert!(join(&v, s.id, 0, key).is_err());
    assert!(matches!(e.receive(&s.pending[1], &dir), Err(Missing(0))));
    assert!(matches!(e.receive(x, &dir), Err(Storage)));
    assert!(e.log.is_empty());
    std::fs::create_dir(&dir).unwrap();
    e.receive(x, &dir).unwrap();
    let ack = e.receive(x, &dir).unwrap();
    assert_eq!(e.log.len(), 1);
    let mut bad = x.clone();
    bad.rows[0].salt[0] ^= 1;
    assert!(matches!(e.receive(&bad, &dir), Err(Conflict)));
    assert!(s.accept(&ack, e.phone.public(), random()).is_err());
    s.accept(&ack, e.phone.public(), e.session).unwrap();
    assert!(s.accept(&ack, e.phone.public(), e.session).is_err());
    std::fs::remove_dir_all(dir).unwrap()
}
#[test]
fn e10_all_boundaries() {
    for n in [1, 2, 3, 5, 12] {
        let s = series(n);
        let pk = s.key.public();
        for a in (1..100).step_by(5) {
            for b in (a + 1..=100).step_by(7) {
                let q = a..b;
                let p = present(&s.pending, q.clone()).unwrap();
                let r = verify(&p, q.clone(), s.id, pk).unwrap();
                assert_eq!(
                    r.iter().map(|x| x.h.i).collect::<Vec<_>>(),
                    s.pending
                        .iter()
                        .flat_map(|x| &x.rows)
                        .filter(|x| q.contains(&x.h.utc))
                        .map(|x| x.h.i)
                        .collect::<Vec<_>>()
                )
            }
        }
    }
}
#[test]
fn e11_events_only() {
    let mut s = Sensor::new(100, 300000, 60000);
    for (i, e) in [
        Start(0),
        Calibration(2),
        LowBattery(10),
        Firmware(3),
        Sync(1),
        Full,
        Loss,
        Shutdown,
        Boot(8),
        Close,
    ]
    .into_iter()
    .enumerate()
    {
        s.emit(i as u64, e)
    }
    assert!(s.state.unknown);
    let mut edge = pair(&s);
    for x in &s.pending {
        assert_eq!(x.after.sample, 0);
        let y = Batch::parse(&x.wire()).unwrap();
        edge.check(&y).unwrap();
        edge.log.push(y)
    }
}
#[test]
fn e12_omissions_ties_and_open_end() {
    let s = series(3);
    let pk = s.key.public();
    assert!(matches!(
        present(&s.pending, 10..101),
        Err(Pending(Some(100)))
    ));
    assert!(matches!(present(&s.pending, 0..10), Err(Pending(None))));
    let q = 10..90;
    let p = present(&s.pending, q.clone()).unwrap();
    let bad = |p: &[Part]| assert!(verify(p, q.clone(), s.id, pk).is_err());
    for i in 0..p.len() {
        let mut v = p.clone();
        v.remove(i);
        bad(&v)
    }
    let mut v = p.clone();
    v[1].items.remove(0);
    bad(&v);
    let mut v = p.clone();
    v[0].path.push(random());
    bad(&v);
    let mut v = p.clone();
    v[0].h.sig[0] ^= 1;
    bad(&v);
    assert!(verify(&p, q.clone(), random(), pk).is_err());
    let mut t = Sensor::new(2, 300000, 60000);
    t.emit(0, Start(10));
    t.read(0, 70);
    t.emit(10, Rate(10, 5, 10));
    t.read(10, 72);
    t.emit(15, Close);
    let p = present(&t.pending, 10..15).unwrap();
    assert_eq!(verify(&p, 10..15, t.id, t.key.public()).unwrap().len(), 2)
}
#[test]
fn wire_and_trust() {
    let s = series(12);
    let x = &s.pending[0];
    let e = pair(&s);
    let data = x.wire();
    for i in 0..data.len() {
        assert!(Batch::parse(&data[..i]).is_err())
    }
    let mut v = data.clone();
    v.push(0);
    assert!(Batch::parse(&v).is_err());
    let mut y = x.clone();
    y.salt[0] ^= 1;
    assert!(e.check(&y).is_err());
    let mut y = x.clone();
    y.rows[1].e = Read(0, 99);
    assert!(e.check(&y).is_err());
    let k = Key(random());
    let c = Credential::issue(&k, e.pk, 10);
    assert!(Edge::pair(&s, &c, k.public(), 10).is_err());
    assert!(Edge::pair(&s, &c, random(), 0).is_err());
}
#[test]
fn local_coverage_counts_only_the_requested_slots() {
    let mut s = Sensor::new(100, 300000, 60000);
    s.emit(0, Start(10));
    s.read(0, 75);
    s.read(30, 75);
    s.emit(40, Rate(10, 0, 40));
    s.emit(50, Close);
    let mut e = pair(&s);
    e.check(&s.pending[0]).unwrap();
    e.log = s.pending;
    assert_eq!(
        e.coverage(20..40),
        Ok(Coverage {
            attempts: 1,
            missing: 1,
            alerts: 0,
            unknown: false
        })
    );
    assert!(e.coverage(40..50).unwrap().unknown)
}
