//! Server half of the EC J-PAKE handshake spoken by the official Geek UI (`gateway.js`).
//!
//! Wire format and hashing follow the official browser client byte for byte:
//! curve secp256k1 (TLS NamedCurve 22); points are `len(1)=65 || 04 || X || Y`;
//! a Schnorr ZKP is `point(V) || len(1)=32 || r`; the ZKP challenge is
//! `SHA256(K(G) || K(V) || K(X) || u32be(len(id)) || id) mod n`, where `K(P)` is
//! `u32be(65) || 04 || X || Y` and `id` is the prover's role (`"server"` / `"client"`).
//! The shared secret is the passcode's UTF-8 bytes read as a big-endian integer,
//! and the session key is `SHA256(x(K))`.

use anyhow::{bail, ensure, Result};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

const POINT_LEN: usize = 65;
/// `ECParameters` prefix the server puts in front of its round-two message: named_curve(3) || secp256k1(22).
const EC_PARAMS: [u8; 3] = [3, 0, 22];
const ROUND_ONE_LEN: usize = 2 * (1 + POINT_LEN + 1 + POINT_LEN + 1 + 32);
const ROUND_TWO_CLIENT_LEN: usize = 1 + POINT_LEN + 1 + POINT_LEN + 1 + 32;

const SELF_ID: &[u8] = b"server";
const PEER_ID: &[u8] = b"client";

fn random_scalar(rng: &SystemRandom) -> Result<Scalar> {
    for _ in 0..8 {
        let mut b = [0u8; 32];
        rng.fill(&mut b).map_err(|_| anyhow::anyhow!("system RNG failure"))?;
        let s = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b));
        if !bool::from(s.is_zero()) {
            return Ok(s);
        }
    }
    bail!("system RNG returned zero scalars")
}

fn encode_point(p: &ProjectivePoint) -> Result<[u8; POINT_LEN]> {
    let ep = p.to_affine().to_encoded_point(false);
    let bytes = ep.as_bytes();
    ensure!(bytes.len() == POINT_LEN, "point at infinity cannot be encoded");
    let mut out = [0u8; POINT_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn hash_point(h: &mut Sha256, p: &ProjectivePoint) -> Result<()> {
    h.update((POINT_LEN as u32).to_be_bytes());
    h.update(encode_point(p)?);
    Ok(())
}

fn zkp_challenge(g: &ProjectivePoint, v: &ProjectivePoint, x: &ProjectivePoint, id: &[u8]) -> Result<Scalar> {
    let mut h = Sha256::new();
    hash_point(&mut h, g)?;
    hash_point(&mut h, v)?;
    hash_point(&mut h, x)?;
    h.update((id.len() as u32).to_be_bytes());
    h.update(id);
    Ok(<Scalar as Reduce<U256>>::reduce_bytes(&h.finalize()))
}

struct Zkp {
    v: ProjectivePoint,
    r: Scalar,
}

fn zkp_prove(rng: &SystemRandom, g: &ProjectivePoint, x: &Scalar, big_x: &ProjectivePoint) -> Result<Zkp> {
    let v_secret = random_scalar(rng)?;
    let v = *g * v_secret;
    let h = zkp_challenge(g, &v, big_x, SELF_ID)?;
    Ok(Zkp { v, r: v_secret - h * x })
}

fn zkp_verify(g: &ProjectivePoint, big_x: &ProjectivePoint, zkp: &Zkp) -> Result<bool> {
    let h = zkp_challenge(g, &zkp.v, big_x, PEER_ID)?;
    Ok(*big_x * h + *g * zkp.r == zkp.v)
}

fn write_point(out: &mut Vec<u8>, p: &ProjectivePoint) -> Result<()> {
    out.push(POINT_LEN as u8);
    out.extend_from_slice(&encode_point(p)?);
    Ok(())
}

fn write_zkp(out: &mut Vec<u8>, z: &Zkp) -> Result<()> {
    write_point(out, &z.v)?;
    out.push(32);
    out.extend_from_slice(&z.r.to_bytes());
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.buf.len() - self.pos >= n, "ECJPAKE message truncated");
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<usize> {
        Ok(self.take(1)?[0] as usize)
    }

    fn point(&mut self) -> Result<ProjectivePoint> {
        let len = self.byte()?;
        ensure!(len == POINT_LEN, "ECJPAKE point length {len} unsupported");
        let ep = EncodedPoint::from_bytes(self.take(len)?).map_err(|_| anyhow::anyhow!("bad SEC1 point"))?;
        let aff = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep))
            .ok_or_else(|| anyhow::anyhow!("ECJPAKE point not on secp256k1"))?;
        let p = ProjectivePoint::from(aff);
        ensure!(p != ProjectivePoint::IDENTITY, "ECJPAKE point at infinity");
        Ok(p)
    }

    fn scalar(&mut self) -> Result<Scalar> {
        let len = self.byte()?;
        ensure!((1..=32).contains(&len), "ECJPAKE scalar length {len} unsupported");
        let mut b = [0u8; 32];
        b[32 - len..].copy_from_slice(self.take(len)?);
        Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(b)))
            .ok_or_else(|| anyhow::anyhow!("ECJPAKE scalar out of range"))
    }

    fn zkp(&mut self) -> Result<Zkp> {
        let v = self.point()?;
        let r = self.scalar()?;
        Ok(Zkp { v, r })
    }

    fn finish(&self) -> Result<()> {
        ensure!(self.pos == self.buf.len(), "ECJPAKE message has trailing bytes");
        Ok(())
    }
}

/// One-shot server context. Any failure poisons it; a new connection starts a new context.
pub struct EcjpakeServer {
    rng: SystemRandom,
    secret: Scalar,
    x1: Scalar,
    x2: Scalar,
    big_x1: ProjectivePoint,
    big_x2: ProjectivePoint,
    big_x3: Option<ProjectivePoint>,
    big_x4: Option<ProjectivePoint>,
    key: Option<[u8; 32]>,
}

impl EcjpakeServer {
    pub fn new(passcode: &str) -> Result<Self> {
        let raw = passcode.as_bytes();
        ensure!(!raw.is_empty() && raw.len() <= 31, "passcode length unsupported");
        let mut b = [0u8; 32];
        b[32 - raw.len()..].copy_from_slice(raw);
        let secret = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(b)))
            .ok_or_else(|| anyhow::anyhow!("passcode scalar out of range"))?;
        let rng = SystemRandom::new();
        let x1 = random_scalar(&rng)?;
        let x2 = random_scalar(&rng)?;
        Ok(Self {
            big_x1: ProjectivePoint::GENERATOR * x1,
            big_x2: ProjectivePoint::GENERATOR * x2,
            rng,
            secret,
            x1,
            x2,
            big_x3: None,
            big_x4: None,
            key: None,
        })
    }

    /// Verify the client's round one (`X3, ZKP(x3), X4, ZKP(x4)`) and return ours.
    pub fn read_client_round_one(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.big_x3.is_none(), "ECJPAKE round one repeated");
        ensure!(msg.len() == ROUND_ONE_LEN, "ECJPAKE round one length {}", msg.len());
        let g = ProjectivePoint::GENERATOR;
        let mut rd = Reader { buf: msg, pos: 0 };
        let x3 = rd.point()?;
        let z3 = rd.zkp()?;
        let x4 = rd.point()?;
        let z4 = rd.zkp()?;
        rd.finish()?;
        ensure!(zkp_verify(&g, &x3, &z3)? && zkp_verify(&g, &x4, &z4)?, "ECJPAKE round one proof rejected");
        self.big_x3 = Some(x3);
        self.big_x4 = Some(x4);

        let mut out = Vec::with_capacity(ROUND_ONE_LEN);
        let z1 = zkp_prove(&self.rng, &g, &self.x1, &self.big_x1)?;
        let z2 = zkp_prove(&self.rng, &g, &self.x2, &self.big_x2)?;
        write_point(&mut out, &self.big_x1)?;
        write_zkp(&mut out, &z1)?;
        write_point(&mut out, &self.big_x2)?;
        write_zkp(&mut out, &z2)?;
        Ok(out)
    }

    /// Verify the client's round two (`Xc, ZKP`), derive the session key and return our round two.
    pub fn read_client_round_two(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.key.is_none(), "ECJPAKE round two repeated");
        let (Some(x3), Some(x4)) = (self.big_x3, self.big_x4) else {
            bail!("ECJPAKE round two before round one");
        };
        ensure!(msg.len() == ROUND_TWO_CLIENT_LEN, "ECJPAKE round two length {}", msg.len());
        let mut rd = Reader { buf: msg, pos: 0 };
        let xc = rd.point()?;
        let zc = rd.zkp()?;
        rd.finish()?;
        let g_client = self.big_x1 + self.big_x2 + x3;
        ensure!(zkp_verify(&g_client, &xc, &zc)?, "ECJPAKE round two proof rejected");

        let x2s = self.x2 * self.secret;
        let k = (xc - x4 * x2s) * self.x2;
        ensure!(k != ProjectivePoint::IDENTITY, "ECJPAKE shared point at infinity");
        let enc = encode_point(&k)?;
        self.key = Some(Sha256::digest(&enc[1..33]).into());

        let g_server = self.big_x1 + x3 + x4;
        let xs = g_server * x2s;
        let zs = {
            let v_secret = random_scalar(&self.rng)?;
            let v = g_server * v_secret;
            let h = zkp_challenge(&g_server, &v, &xs, SELF_ID)?;
            Zkp { v, r: v_secret - h * x2s }
        };
        let mut out = Vec::with_capacity(EC_PARAMS.len() + ROUND_TWO_CLIENT_LEN);
        out.extend_from_slice(&EC_PARAMS);
        write_point(&mut out, &xs)?;
        write_zkp(&mut out, &zs)?;
        Ok(out)
    }

    /// 32-byte `SHA256(x(K))`; the link uses bytes 0..16 as AES key and 16..24 as nonce salt.
    pub fn session_key(&self) -> Option<[u8; 32]> {
        self.key
    }
}

/// Test-only client half mirroring `gateway.js`, used to prove interop in unit tests.
#[cfg(test)]
pub mod test_client {
    use super::*;

    pub struct EcjpakeClient {
        rng: SystemRandom,
        secret: Scalar,
        x1: Scalar,
        x2: Scalar,
        big_x1: ProjectivePoint,
        big_x2: ProjectivePoint,
        big_x3: Option<ProjectivePoint>,
        big_x4: Option<ProjectivePoint>,
    }

    fn prove(rng: &SystemRandom, g: &ProjectivePoint, x: &Scalar, big_x: &ProjectivePoint) -> Result<Zkp> {
        let v_secret = random_scalar(rng)?;
        let v = *g * v_secret;
        let h = zkp_challenge(g, &v, big_x, PEER_ID)?;
        Ok(Zkp { v, r: v_secret - h * x })
    }

    fn verify(g: &ProjectivePoint, big_x: &ProjectivePoint, z: &Zkp) -> Result<bool> {
        let h = zkp_challenge(g, &z.v, big_x, SELF_ID)?;
        Ok(*big_x * h + *g * z.r == z.v)
    }

    impl EcjpakeClient {
        pub fn new(passcode: &str) -> Self {
            let mut b = [0u8; 32];
            b[32 - passcode.len()..].copy_from_slice(passcode.as_bytes());
            let rng = SystemRandom::new();
            let x1 = random_scalar(&rng).unwrap();
            let x2 = random_scalar(&rng).unwrap();
            Self {
                secret: Scalar::from_repr(FieldBytes::from(b)).unwrap(),
                big_x1: ProjectivePoint::GENERATOR * x1,
                big_x2: ProjectivePoint::GENERATOR * x2,
                rng,
                x1,
                x2,
                big_x3: None,
                big_x4: None,
            }
        }

        pub fn write_round_one(&self) -> Vec<u8> {
            let g = ProjectivePoint::GENERATOR;
            let mut out = Vec::new();
            write_point(&mut out, &self.big_x1).unwrap();
            write_zkp(&mut out, &prove(&self.rng, &g, &self.x1, &self.big_x1).unwrap()).unwrap();
            write_point(&mut out, &self.big_x2).unwrap();
            write_zkp(&mut out, &prove(&self.rng, &g, &self.x2, &self.big_x2).unwrap()).unwrap();
            out
        }

        pub fn read_round_one(&mut self, msg: &[u8]) -> Result<()> {
            let g = ProjectivePoint::GENERATOR;
            let mut rd = Reader { buf: msg, pos: 0 };
            let x3 = rd.point()?;
            let z3 = rd.zkp()?;
            let x4 = rd.point()?;
            let z4 = rd.zkp()?;
            ensure!(verify(&g, &x3, &z3)? && verify(&g, &x4, &z4)?, "server round one rejected");
            self.big_x3 = Some(x3);
            self.big_x4 = Some(x4);
            Ok(())
        }

        pub fn write_round_two(&self) -> Vec<u8> {
            let gc = self.big_x1 + self.big_x3.unwrap() + self.big_x4.unwrap();
            let s = self.x2 * self.secret;
            let xc = gc * s;
            let mut out = Vec::new();
            write_point(&mut out, &xc).unwrap();
            write_zkp(&mut out, &prove(&self.rng, &gc, &s, &xc).unwrap()).unwrap();
            out
        }

        pub fn read_round_two(&self, msg: &[u8]) -> Result<[u8; 32]> {
            ensure!(msg.len() > 3 && msg[..3] == EC_PARAMS, "missing ECParameters");
            let mut rd = Reader { buf: &msg[3..], pos: 0 };
            let xs = rd.point()?;
            let zs = rd.zkp()?;
            let gs = self.big_x1 + self.big_x2 + self.big_x3.unwrap();
            ensure!(verify(&gs, &xs, &zs)?, "server round two rejected");
            let k = (xs - self.big_x4.unwrap() * (self.x2 * self.secret)) * self.x2;
            let enc = encode_point(&k)?;
            Ok(Sha256::digest(&enc[1..33]).into())
        }
    }
}
