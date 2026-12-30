use super::*;
use std::{hint::black_box, time::Instant};
pub fn hour() -> Sensor {
    let mut s = Sensor::new(1000, 300000, 60000);
    s.emit(0, Start(1000));
    s.read(0, 70);
    let mut attempts = 0;
    for second in 0..3600 {
        let t = (second + 1) * 1000;
        match second {
            900 => s.emit(t, Down),
            1200 => s.emit(t, Up(s.state.down, t)),
            1800 => s.emit(t, Rate(1000, 500, t)),
            2700 => s.emit(t, Pause),
            3000 => {
                s.emit(t, Rate(500, 1000, t));
                s.emit(t, Resume(t))
            }
            _ => (),
        }
        if s.state.mode == 1 {
            for dt in (0..1000).step_by(s.state.period as usize) {
                attempts += 1;
                if attempts % 260 == 0 {
                    s.emit(t + dt, Failed(t + dt, 1))
                } else {
                    s.read(t + dt, 70 + attempts % 12)
                }
            }
        }
    }
    s.emit(3601000, Close);
    s
}
pub fn pair(s: &Sensor) -> Edge {
    let issuer = Key(random());
    Edge::pair(
        s,
        &Credential::issue(&issuer, s.key.public(), 9999),
        issuer.public(),
        0,
    )
    .unwrap()
}
fn timed<T>(n: usize, op: &str, rounds: usize, bytes: usize, mut f: impl FnMut() -> T) {
    black_box(f());
    let mut times = vec![];
    for _ in 0..rounds {
        let start = Instant::now();
        let value = black_box(f());
        times.push(start.elapsed().as_nanos());
        drop(value)
    }
    times.sort();
    println!(
        "{n},{op},{rounds},{bytes},{:.3},{:.3}",
        times[rounds / 2] as f64 / 1000.,
        times[(95 * rounds).div_ceil(100) - 1] as f64 / 1000.
    );
}
fn bench() {
    println!("records,operation,rounds,bytes,median_us,p95_us");
    for n in [10, 50, 100, 500, 1000, 5000] {
        let mut s = Sensor::new(n, 300000, 60000);
        s.emit(0, Start(4));
        for i in 0..n - 1 {
            s.read(i as u64 * 4, 72)
        }
        let x = &s.pending[0];
        let r = &x.rows;
        let k = &s.key;
        let edge = pair(&s);
        let rounds = if n > 1000 { 5 } else { 11 };
        timed(n, "R1_individual", rounds, 64 * n, || {
            r.iter().map(|r| k.sign(&r.wire())).collect::<Vec<_>>()
        });
        timed(n, "R2_flat", rounds, 64, || {
            k.sign(&hash(&arr(r.iter().map(|r| r.wire()).collect())))
        });
        timed(n, "R3_merkle", rounds, 64, || {
            k.sign(
                &tree(&r.iter().map(|r| domain(0, r.wire())).collect::<Vec<_>>())
                    .last()
                    .unwrap()[0],
            )
        });
        timed(n, "A_split", rounds, 64, || {
            k.sign(
                &tree(&r.iter().map(|r| r.leaf()).collect::<Vec<_>>())
                    .last()
                    .unwrap()[0],
            )
        });
        timed(n, "C_sensor", rounds, x.wire().len(), || {
            let mut a = Sensor::new(n, 300000, 60000);
            a.emit(0, Start(4));
            for i in 0..n - 1 {
                a.read(i as u64 * 4, 72)
            }
            a
        });
        timed(n, "C_mobile", rounds, x.wire().len(), || {
            edge.check(x).unwrap()
        });
        let mut s = Sensor::new(n, 300000, 60000);
        s.emit(0, Start(4));
        s.read(0, 72);
        s.flush(0, 2);
        for i in 1..=n {
            s.read(i as u64 * 4, 72)
        }
        s.emit(4 * (n as u64 + 1), Close);
        let pk = s.key.public();
        for pct in [0, 1, 10, 25, 50, 100] {
            let take = (n * pct / 100).max(usize::from(pct > 0));
            let start = if pct == 0 { 1 } else { 4 };
            let q = start..4 + 4 * take as u64;
            let p = present(&s.pending, q.clone()).unwrap();
            let bytes = size(&p);
            timed(n, &format!("B_prove_{pct}"), rounds, bytes, || {
                present(&s.pending, q.clone()).unwrap()
            });
            timed(n, &format!("B_verify_{pct}"), rounds, bytes, || {
                verify(&p, q.clone(), s.id, pk).unwrap()
            });
        }
    }
}
pub fn run() {
    if std::env::args().nth(1).as_deref() == Some("bench") {
        return bench();
    }
    let mut s = hour();
    let mut edge = pair(&s);
    let session_key = random();
    let dir = std::env::temp_dir().join(format!("iomt-{:032x}", u128::from_be_bytes(s.id)));
    std::fs::create_dir(&dir).unwrap();
    while let Some(x) = s.pending.first() {
        let mut parts = split(x, session_key);
        parts.reverse();
        let received = join(&parts, s.id, x.h.seq, session_key).unwrap();
        let decoded = Batch::parse(&received).unwrap();
        let ack = edge.receive(&decoded, &dir).unwrap();
        s.accept(&ack, edge.phone.public(), edge.session).unwrap();
    }
    println!(
        "{} lots verificats i confirmats, {} pendents",
        edge.log.len(),
        s.pending.len()
    );
    for q in [
        1000..3601000,
        902000..1199000,
        902000..905000,
        3599000..3602000,
    ] {
        match present(&edge.log, q.clone()) {
            Ok(p) => {
                let r = verify(&p, q.clone(), s.id, edge.pk).unwrap();
                let c = edge.coverage(q.clone()).unwrap();
                let count = |f: fn(Event) -> bool| r.iter().filter(|x| f(x.e)).count();
                println!("{q:?} ms | integritat correcta, rang complet | {} lectures, {} intents fallits, {} heartbeats | {} bytes",count(|e|matches!(e,Read(..))),count(|e|matches!(e,Failed(..))),count(|e|matches!(e,Beat(..))),size(&p));
                println!(
                    "  Mòbil | {} intents, {} absents, {} alertes, cobertura indeterminada = {}",
                    c.attempts, c.missing, c.alerts, c.unknown
                );
            }
            Err(Issue::Pending(Some(t))) => {
                println!("{q:?} ms | cobertura pendent, darrera evidència a {t} ms")
            }
            Err(e) => println!("{q:?} ms | {e:?}"),
        }
    }
    std::fs::remove_dir_all(dir).unwrap()
}
