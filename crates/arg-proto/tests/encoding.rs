//! Canonical encoding: the worked example of spec 00 section 4.5, the decoder rejections of
//! sections 4.2 and 4.3, and property tests for rule 6, `Encode(Decode(b)) = b`.

use arg_crypto::label::reg;
use arg_proto::envelope::{ChainLink, HeadRef, SignedStatement, StatementTbs};
use arg_proto::registry::{KeyUsage, LogKind, StatementType};
use arg_proto::{
    Bytes, Decode, Encode, Error, Hash, HpkeBox, Id, List, PublicKey, Set, Signature, Text,
};
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn example_head() -> HeadRef {
    HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: Id::new(hex("00112233445566778899aabbccddeeff").try_into().unwrap()).unwrap(),
        seq: 5,
        entry_hash: Hash(arg_crypto::hash::h(b"abc")),
    }
}

#[test]
fn section_4_5_worked_example() {
    let head = example_head();
    let enc = head.to_bytes();
    assert_eq!(
        enc,
        hex("0001 00112233445566778899aabbccddeeff 0000000000000005
             ba7816bf8f01cfea414140de5dae2223 b00361a396177a9cb410ff61f20015ad")
    );
    // 1. As a one-element set: prefix 0000003a, 62 bytes in all.
    let set = Set::<HeadRef, 16>::new(vec![head]).unwrap().to_bytes();
    assert_eq!(set.len(), 62);
    assert_eq!(set[..4], hex("0000003a")[..]);
    // 3. LH over the 62 bytes.
    assert_eq!(
        arg_crypto::hash::lh_test(reg::TEST_EXAMPLE, &set).to_vec(),
        hex("2e01df3b1fe3803f3bdc3ebbe78e740abae8eafbfe51e75048aa4b07c3bb0ad2")
    );
    // 4. optional<Timestamp>.
    assert_eq!(None::<u64>.to_bytes(), hex("00"));
    assert_eq!(
        Some(1_795_651_200_000u64).to_bytes(),
        hex("01 000001a21526e400")
    );
    // Decoding reproduces the value.
    assert_eq!(HeadRef::from_bytes(&enc).unwrap(), example_head());
}

#[test]
fn decoders_reject() {
    use Error::*;
    let head = example_head().to_bytes();
    // Trailing bytes and truncation.
    assert_eq!(
        HeadRef::from_bytes(&[head.clone(), vec![0]].concat()),
        Err(Malformed)
    );
    assert_eq!(HeadRef::from_bytes(&head[..57]), Err(Malformed));
    // Unregistered log kind (section 10.2), zero Id (section 5, rule 2).
    let mut bad = head.clone();
    bad[1] = 9;
    assert_eq!(HeadRef::from_bytes(&bad), Err(UnknownType));
    let mut bad = head.clone();
    bad[2..18].fill(0);
    assert_eq!(HeadRef::from_bytes(&bad), Err(Malformed));
    // bool and optional.
    assert_eq!(bool::from_bytes(&[2]), Err(Malformed));
    assert_eq!(Option::<u8>::from_bytes(&[2, 0]), Err(Malformed));
    // bytes<M>: over M, and a length beyond the input.
    assert_eq!(
        Bytes::<3>::from_bytes(&hex("00000004 01020304")),
        Err(Malformed)
    );
    assert_eq!(
        Bytes::<9>::from_bytes(&hex("00000004 010203")),
        Err(Malformed)
    );
    assert_eq!(
        Bytes::<{ u32::MAX }>::from_bytes(&hex("ffffffff")),
        Err(Malformed)
    );
    // text<M>: invalid UTF-8 and NUL.
    assert_eq!(Text::<8>::from_bytes(&hex("00000001 ff")), Err(Malformed));
    assert_eq!(Text::<8>::from_bytes(&hex("00000002 6100")), Err(Malformed));
    assert_eq!(
        Text::<8>::from_bytes(&hex("00000002 6162"))
            .unwrap()
            .as_str(),
        "ab"
    );
    // list<T; M>: an element crossing L, and more than M elements.
    assert_eq!(
        List::<u16, 4>::from_bytes(&hex("00000003 000100")),
        Err(Malformed)
    );
    assert_eq!(
        List::<u16, 1>::from_bytes(&hex("00000004 00010002")),
        Err(Malformed)
    );
    assert_eq!(
        List::<u16, 2>::from_bytes(&hex("00000004 00020001"))
            .unwrap()
            .to_vec(),
        vec![2, 1]
    );
    // set<T; M>: unsorted and duplicate elements.
    assert_eq!(
        Set::<u16, 4>::from_bytes(&hex("00000004 00020001")),
        Err(Malformed)
    );
    assert_eq!(
        Set::<u16, 4>::from_bytes(&hex("00000004 00010001")),
        Err(Malformed)
    );
    assert_eq!(
        Set::<u16, 4>::new(vec![2, 1, 3]).unwrap().to_vec(),
        vec![1, 2, 3]
    );
    assert_eq!(Set::<u16, 4>::new(vec![1, 1]), Err(Malformed));
    // Code fields: unlisted key usage is Malformed (section 10.2).
    assert_eq!(KeyUsage::from_bytes(&hex("0009")), Err(Malformed));
    assert_eq!(StatementType::from_bytes(&hex("000d")), Err(UnknownType));
    // Public keys (section 3.4): compressed form, wrong prefix, off-curve.
    let g = generator();
    assert!(PublicKey::new(&g).is_ok());
    let mut compressed = g[..33].to_vec();
    compressed[0] = 0x02;
    assert_eq!(PublicKey::new(&compressed), Err(Malformed));
    let mut bad = g.clone();
    bad[0] = 0x06;
    assert_eq!(PublicKey::new(&bad), Err(Malformed));
    let mut bad = g.clone();
    bad[64] ^= 1;
    assert_eq!(PublicKey::new(&bad), Err(Malformed));
    // An HpkeBox's enc is checked like any public key.
    let hb = [bad, hex("00000000")].concat();
    assert_eq!(HpkeBox::<16>::from_bytes(&hb), Err(Malformed));
}

fn generator() -> Vec<u8> {
    hex(
        "04 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
            4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    )
}

#[test]
fn statement_tbs_layout() {
    // Fields in declared order: no tags, no padding.
    let tbs = StatementTbs {
        suite: 1,
        statement_type: StatementType::VaultWrite.code(),
        signer_user_id: Id::new([1; 16]).unwrap(),
        signer_device_id: Id::new([2; 16]).unwrap(),
        signer_key_hash: Hash([3; 32]),
        signer_counter: 4,
        created_at: 5,
        chain: None,
        observed_heads: Set::default(),
        payload: Bytes::new(vec![6]).unwrap(),
    };
    let e = tbs.to_bytes();
    assert_eq!(e.len(), 2 + 2 + 16 + 16 + 32 + 8 + 8 + 1 + 4 + 4 + 1);
    assert_eq!(&e[..4], &[0, 1, 0, 8]);
    // chain absent, no observed heads, a one-byte payload.
    assert_eq!(e[e.len() - 10..], hex("00 00000000 00000001 06")[..]);
}

// Strategies.

fn id() -> impl Strategy<Value = Id> {
    any::<[u8; 16]>().prop_filter_map("zero id", |b| Id::new(b).ok())
}

fn hash() -> impl Strategy<Value = Hash> {
    any::<[u8; 32]>().prop_map(Hash)
}

fn log_kind() -> impl Strategy<Value = LogKind> {
    prop::sample::select(LogKind::ALL)
}

fn head() -> impl Strategy<Value = HeadRef> {
    (log_kind(), id(), any::<u64>(), hash()).prop_map(|(log_kind, log_id, seq, entry_hash)| {
        HeadRef {
            log_kind,
            log_id,
            seq,
            entry_hash,
        }
    })
}

fn chain() -> impl Strategy<Value = ChainLink> {
    (log_kind(), id(), any::<u64>(), hash()).prop_map(|(log_kind, log_id, seq, prev)| ChainLink {
        log_kind,
        log_id,
        seq,
        prev,
    })
}

fn tbs() -> impl Strategy<Value = StatementTbs> {
    (
        (
            any::<u16>(),
            any::<u16>(),
            id(),
            id(),
            hash(),
            any::<u64>(),
            any::<u64>(),
        ),
        proptest::option::of(chain()),
        prop::collection::vec(head(), 0..5),
        prop::collection::vec(any::<u8>(), 0..300),
    )
        .prop_map(
            |((suite, statement_type, u, d, k, counter, at), chain, heads, payload)| StatementTbs {
                suite,
                statement_type,
                signer_user_id: u,
                signer_device_id: d,
                signer_key_hash: k,
                signer_counter: counter,
                created_at: at,
                chain,
                observed_heads: Set::new(heads).unwrap(),
                payload: Bytes::new(payload).unwrap(),
            },
        )
}

fn statement() -> impl Strategy<Value = SignedStatement> {
    (tbs(), any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(|(tbs, r, s)| SignedStatement {
        tbs,
        signature: Signature([r, s].concat().try_into().unwrap()),
    })
}

/// Rule 6 on any input: whatever decodes re-encodes to the same bytes.
fn round_trips<T: Decode + Encode>(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(v) = T::from_bytes(b) {
        prop_assert_eq!(v.to_bytes(), b);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn values_round_trip(s in statement()) {
        let b = s.to_bytes();
        prop_assert_eq!(SignedStatement::from_bytes(&b)?, s);
    }

    /// Mutated valid encodings: a byte changed, bytes cut, or a byte inserted.
    #[test]
    fn mutated_statements_decode_canonically(
        s in statement(),
        at in any::<prop::sample::Index>(),
        v in any::<u8>(),
        op in 0u8..3,
    ) {
        let mut b = s.to_bytes();
        let i = at.index(b.len());
        match op {
            0 => b[i] = v,
            1 => b.truncate(i),
            _ => b.insert(i, v),
        }
        round_trips::<SignedStatement>(&b)?;
    }

    #[test]
    fn arbitrary_bytes_decode_canonically(b in prop::collection::vec(any::<u8>(), 0..200)) {
        round_trips::<Set<HeadRef, 16>>(&b)?;
        round_trips::<List<Bytes<8>, 4>>(&b)?;
        round_trips::<Set<u16, 8>>(&b)?;
        round_trips::<Text<64>>(&b)?;
        round_trips::<Option<ChainLink>>(&b)?;
        round_trips::<HeadRef>(&b)?;
        round_trips::<bool>(&b)?;
    }

    #[test]
    fn sets_sort_and_reject_duplicates(v in prop::collection::vec(any::<u16>(), 0..8)) {
        let mut sorted = v.clone();
        sorted.sort();
        sorted.dedup();
        match Set::<u16, 8>::new(v.clone()) {
            Ok(s) => {
                prop_assert_eq!(s.to_vec(), sorted.clone());
                prop_assert_eq!(Set::<u16, 8>::from_bytes(&s.to_bytes())?, s);
            }
            Err(e) => {
                prop_assert_eq!(e, Error::Malformed);
                prop_assert!(sorted.len() < v.len());
            }
        }
    }
}
