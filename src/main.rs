use std::{hint::black_box, ops::Range, time::Instant};
type Hash = [u8; 32];
type Sample = [u8; 24];
extern "C" {
    fn setup();
    fn digest(p: *const u8, n: usize, out: *mut u8);
    fn signature(a: i32, p: *const u8, n: usize, out: *mut u8) -> usize;
    fn verify_sig(a: i32, p: *const u8, n: usize, s: *const u8, l: usize) -> i32;
    fn crypt_batch(
        a: i32,
        e: i32,
        iv: *const u8,
        p: *const u8,
        n: i32,
        out: *mut u8,
        t: *mut u8,
    ) -> i32;
}
fn hash(p: &[u8]) -> Hash {
    let mut h = [0; 32];
    unsafe { digest(p.as_ptr(), p.len(), h.as_mut_ptr()) };
    h
}
fn sign(a: i32, p: &[u8]) -> Vec<u8> {
    let mut s = vec![0; 80];
    let n = unsafe { signature(a, p.as_ptr(), p.len(), s.as_mut_ptr()) };
    s.truncate(n);
    s
}
fn verify(a: i32, p: &[u8], s: &[u8]) -> bool {
    unsafe { verify_sig(a, p.as_ptr(), p.len(), s.as_ptr(), s.len()) == 1 }
}
fn cipher(a: i32, enc: bool, id: u64, p: &[u8], tag: &mut [u8; 16]) -> Option<Vec<u8>> {
    let mut out = vec![0; p.len() + 16];
    let mut iv = [0; 12];
    iv[4..].copy_from_slice(&id.to_be_bytes());
    let ok = unsafe {
        crypt_batch(
            a,
            enc as i32,
            iv.as_ptr(),
            p.as_ptr(),
            p.len().try_into().unwrap(),
            out.as_mut_ptr(),
            tag.as_mut_ptr(),
        )
    };
    out.truncate(p.len());
    (ok == 1).then_some(out)
}
fn leaf(x: &Sample) -> Hash {
    let mut b = [0; 25];
    b[1..].copy_from_slice(x);
    hash(&b)
}
fn parent(l: Hash, r: Hash) -> Hash {
    let mut b = [1; 65];
    b[1..33].copy_from_slice(&l);
    b[33..].copy_from_slice(&r);
    hash(&b)
}
// Arbre ordenat. Un node imparell puja sense duplicar-se.
fn tree(x: &[Sample]) -> Vec<Vec<Hash>> {
    let mut t = vec![x.iter().map(leaf).collect::<Vec<_>>()];
    while t.last().unwrap().len() > 1 {
        let layer = t
            .last()
            .unwrap()
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    parent(p[0], p[1])
                } else {
                    p[0]
                }
            })
            .collect();
        t.push(layer)
    }
    t
}
fn proof(t: &[Vec<Hash>], mut q: Range<usize>) -> Vec<Hash> {
    let mut v = vec![];
    for row in &t[..t.len() - 1] {
        if q.start % 2 == 1 {
            v.push(row[q.start - 1])
        }
        if q.end % 2 == 1 && q.end < row.len() {
            v.push(row[q.end])
        }
        q = q.start / 2..q.end.div_ceil(2);
    }
    v
}
fn restore(mut n: usize, q: Range<usize>, x: &[Sample], path: &[Hash]) -> Option<Hash> {
    if q.is_empty() || q.end > n || x.len() != q.len() {
        return None;
    }
    let mut l = q.start;
    let mut r = q.end;
    let mut v = x.iter().map(leaf).collect::<Vec<_>>();
    let mut it = path.iter();
    while n > 1 {
        if l % 2 == 1 {
            v.insert(0, *it.next()?)
        }
        if r % 2 == 1 && r < n {
            v.push(*it.next()?)
        }
        v = v
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    parent(p[0], p[1])
                } else {
                    p[0]
                }
            })
            .collect();
        l /= 2;
        r = r.div_ceil(2);
        n = n.div_ceil(2);
    }
    (it.next().is_none()).then_some(v[0])
}
// Versió, clau de prova, mode, número de lot, recompte, hash anterior i compromís.
fn header(mode: u8, n: usize, h: Hash) -> Vec<u8> {
    [
        &b"IoMT-v1/did:example:sensor#k1"[..],
        &[mode],
        &1u64.to_be_bytes(),
        &(n as u64).to_be_bytes(),
        &[0; 32],
        &h,
    ]
    .concat()
}
fn bench<T>(n: usize, alg: &str, op: &str, rounds: usize, mut f: impl FnMut() -> T) {
    black_box(f());
    let mut times = Vec::new();
    for _ in 0..rounds {
        let start = Instant::now();
        let result = black_box(f());
        times.push(start.elapsed().as_nanos());
        drop(result)
    }
    times.sort();
    println!(
        "{n},{alg},{op},{rounds},{:.3},{:.3}",
        times[rounds / 2] as f64 / 1000.,
        times[(95 * rounds).div_ceil(100) - 1] as f64 / 1000.
    );
}
fn main() {
    unsafe { setup() };
    let mut id = 0u64;
    println!("samples,algorithm,operation,rounds,median_us,p95_us");
    for n in [10usize, 100, 1000] {
        let x: Vec<Sample> = (0..n as u64)
            .map(|i| {
                let mut s = [0; 24];
                s[..8].copy_from_slice(&i.to_be_bytes());
                s[8..16].copy_from_slice(&(1800000000 + i).to_be_bytes());
                s[16..].copy_from_slice(&(65 + i % 15).to_be_bytes());
                s
            })
            .collect();
        let raw = x.as_flattened();
        let t = tree(&x);
        let root = t.last().unwrap()[0];
        let q = n * 4 / 10..n / 2;
        let path = proof(&t, q.clone());
        eprintln!("{n} samples, {:?}, {} proof bytes", q, path.len() * 32);
        assert_eq!(restore(n, q.clone(), &x[q.clone()], &path), Some(root));
        let mut bad = x[q.clone()].to_vec();
        bad[0][23] ^= 1;
        assert_ne!(restore(n, q.clone(), &bad, &path), Some(root));
        assert_eq!(restore(n, q.clone(), &bad[1..], &path), None);
        bench(n, "SHA256", "tree", 201, || tree(&x));
        bench(n, "SHA256", "proof_cached", 201, || proof(&t, q.clone()));
        for (a, alg) in [(0, "Ed25519"), (1, "P256_SHA256")] {
            let each = || x.iter().map(|s| sign(a, s)).collect::<Vec<_>>();
            let signatures = each();
            bench(n, alg, "sign_each", 31, each);
            bench(n, alg, "verify_each", 31, || {
                assert!(x.iter().zip(&signatures).all(|(s, sig)| verify(a, s, sig)))
            });
            let flat = || header(0, n, hash(raw));
            let merkle = || header(1, n, tree(&x).last().unwrap()[0]);
            let fs = sign(a, &flat());
            let ms = sign(a, &header(1, n, root));
            assert!(!verify(a, &header(1, n + 1, root), &ms));
            bench(n, alg, "flat_sign", 101, || sign(a, &flat()));
            bench(n, alg, "flat_verify", 101, || {
                assert!(verify(a, &flat(), &fs))
            });
            bench(n, alg, "merkle_sign", 101, || sign(a, &merkle()));
            bench(n, alg, "merkle_verify", 101, || {
                assert!(verify(a, &merkle(), &ms))
            });
            bench(n, alg, "range_verify", 101, || {
                let h = restore(n, q.clone(), &x[q.clone()], &path).unwrap();
                assert!(verify(a, &header(1, n, h), &ms))
            });
        }
        for (a, alg) in [(0, "AES256GCM"), (1, "ChaCha20Poly1305")] {
            let mut tag = [0; 16];
            bench(n, alg, "encrypt", 501, || {
                id += 1;
                cipher(a, true, id, raw, &mut tag).unwrap()
            });
            id += 1;
            let ct = cipher(a, true, id, raw, &mut tag).unwrap();
            assert_eq!(cipher(a, false, id, &ct, &mut tag).unwrap(), raw);
            bench(n, alg, "decrypt", 501, || {
                cipher(a, false, id, &ct, &mut tag).unwrap()
            });
            tag[0] ^= 1;
            assert!(cipher(a, false, id, &ct, &mut tag).is_none());
        }
    }
}
#[test]
fn all_small_ranges() {
    for n in 1..=33 {
        let x: Vec<Sample> = (0..n).map(|i| [i as u8; 24]).collect();
        let t = tree(&x);
        let root = t.last().unwrap()[0];
        for i in 0..n {
            for j in i + 1..=n {
                let q = i..j;
                let mut path = proof(&t, q.clone());
                let check = |p: &[Hash]| restore(n, q.clone(), &x[q.clone()], p);
                assert_eq!(check(&path), Some(root));
                if !path.is_empty() {
                    path[0][0] ^= 1;
                    assert_ne!(check(&path), Some(root));
                    path[0][0] ^= 1;
                }
                path.push(root);
                assert_eq!(check(&path), None);
            }
        }
    }
}
