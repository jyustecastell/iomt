use super::*;
extern "C" {
    fn digest(p: *const u8, n: usize, out: *mut u8);
    fn random_bytes(p: *mut u8, n: i32);
    fn ed_sign(k: *const u8, p: *const u8, n: usize, s: *mut u8, pk: *mut u8);
    fn ed_check(pk: *const u8, p: *const u8, n: usize, s: *const u8) -> i32;
    fn crypt_local(
        k: *const u8,
        a: i32,
        e: i32,
        iv: *const u8,
        p: *const u8,
        n: i32,
        out: *mut u8,
        t: *mut u8,
    ) -> i32;
}
pub fn random<const N: usize>() -> [u8; N] {
    let mut x = [0; N];
    unsafe { random_bytes(x.as_mut_ptr(), N.try_into().unwrap()) };
    x
}
pub fn hash(p: &[u8]) -> Hash {
    let mut h = [0; 32];
    unsafe { digest(p.as_ptr(), p.len(), h.as_mut_ptr()) };
    h
}
pub fn domain(d: u8, p: Bytes) -> Hash {
    hash(&[&[d][..], &p].concat())
}
pub struct Key(pub Hash);
impl Key {
    pub fn sign(&self, p: &[u8]) -> Sig {
        self.pair(p).0
    }
    pub fn public(&self) -> Hash {
        self.pair(&[]).1
    }
    fn pair(&self, p: &[u8]) -> (Sig, Hash) {
        let mut s = [0; 64];
        let mut k = [0; 32];
        unsafe {
            ed_sign(
                self.0.as_ptr(),
                p.as_ptr(),
                p.len(),
                s.as_mut_ptr(),
                k.as_mut_ptr(),
            )
        };
        (s, k)
    }
}
pub fn valid(pk: Hash, p: &[u8], s: &Sig) -> bool {
    unsafe { ed_check(pk.as_ptr(), p.as_ptr(), p.len(), s.as_ptr()) == 1 }
}
pub fn crypt(k: Hash, p: &[u8], seal: bool) -> Option<Bytes> {
    let (iv, body, mut tag): ([u8; 12], _, [u8; 16]) = if seal {
        (random(), p, [0; 16])
    } else {
        if p.len() < 28 {
            return None;
        }
        (
            p[..12].try_into().ok()?,
            &p[12..p.len() - 16],
            p[p.len() - 16..].try_into().ok()?,
        )
    };
    let mut out = vec![0; body.len() + 16];
    if unsafe {
        crypt_local(
            k.as_ptr(),
            0,
            seal as i32,
            iv.as_ptr(),
            body.as_ptr(),
            body.len().try_into().ok()?,
            out.as_mut_ptr(),
            tag.as_mut_ptr(),
        )
    } != 1
    {
        return None;
    }
    out.truncate(body.len());
    Some(if seal {
        [&iv[..], &out, &tag].concat()
    } else {
        out
    })
}
// Deterministic CBOR subset: definite length arrays, unsigned integers, bstr, tstr.
fn major(m: u8, v: u64) -> Bytes {
    let (ai, len) = match v {
        0..=23 => (v as u8, 0),
        24..=255 => (24, 1),
        256..=65535 => (25, 2),
        65536..=4294967295 => (26, 4),
        _ => (27, 8),
    };
    [&[m | ai][..], &v.to_be_bytes()[8 - len..]].concat()
}
pub fn u(v: u64) -> Bytes {
    major(0, v)
}
pub fn b(v: &[u8]) -> Bytes {
    [major(64, v.len() as u64), v.to_vec()].concat()
}
pub fn txt(v: &str) -> Bytes {
    [major(96, v.len() as u64), v.as_bytes().to_vec()].concat()
}
pub fn arr(v: Vec<Bytes>) -> Bytes {
    [major(128, v.len() as u64), v.concat()].concat()
}
pub const DID: &str = "did:example:iomt-8f72a91c";
const KID: &str = "did:example:iomt-8f72a91c#key-1";
fn protected() -> Bytes {
    [vec![0xa2, 1, 0x27, 4], b(KID.as_bytes())].concat()
}
impl Header {
    fn body(&self) -> Bytes {
        let h = self;
        arr(vec![
            u(1),
            txt(DID),
            txt(KID),
            b(&h.id),
            u(h.seq),
            u(h.first),
            u(h.last),
            u(h.n),
            u(h.start),
            u(h.end),
            u(h.closed),
            b(&h.root),
            b(&h.prev),
            b(&h.meta),
            u(h.uncertain as u64),
        ])
    }
    pub fn input(&self) -> Bytes {
        arr(vec![
            txt("Signature1"),
            b(&protected()),
            b(&[]),
            b(&self.body()),
        ])
    }
    pub fn wire(&self) -> Bytes {
        [
            vec![0xd2],
            arr(vec![
                b(&protected()),
                vec![0xa0],
                b(&self.body()),
                b(&self.sig),
            ]),
        ]
        .concat()
    }
    pub fn link(&self) -> Hash {
        domain(2, self.wire())
    }
}
