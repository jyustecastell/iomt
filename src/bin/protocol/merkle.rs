use super::*;
pub fn parent(l: Hash, r: Hash) -> Hash {
    let mut b = [1; 65];
    b[1..33].copy_from_slice(&l);
    b[33..].copy_from_slice(&r);
    hash(&b)
}
// Arbre ordenat. Un node imparell puja sense duplicar-se.
pub fn tree(x: &[Hash]) -> Vec<Vec<Hash>> {
    let mut t = vec![x.to_vec()];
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
pub fn proof(t: &[Vec<Hash>], mut q: Range<usize>) -> Vec<Hash> {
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
pub fn restore(mut n: usize, q: Range<usize>, x: &[Hash], path: &[Hash]) -> Option<Hash> {
    if q.is_empty() || q.end > n || x.len() != q.len() {
        return None;
    }
    let mut l = q.start;
    let mut r = q.end;
    let mut v = x.to_vec();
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
// One complete subtree per set bit of the leaf count.
#[derive(Default)]
pub struct Frontier(Vec<Option<Hash>>);
impl Frontier {
    pub fn push(&mut self, mut h: Hash) {
        for slot in &mut self.0 {
            if let Some(l) = slot.take() {
                h = parent(l, h)
            } else {
                *slot = Some(h);
                return;
            }
        }
        self.0.push(Some(h))
    }
    pub fn root(&self) -> Hash {
        self.0
            .iter()
            .flatten()
            .copied()
            .reduce(|r, l| parent(l, r))
            .unwrap()
    }
}
