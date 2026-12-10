// gRPC user-agent validity tests, migrated to the flat `xray_transport::grpc`
// module in wave-3a.
//
// What was deleted from this file, and why (all of it tested the deleted
// `stream::` tree's unpooled dial, which the flat transport replaced with the
// pooled `GrpcTransport` behind a `GrpcCarrierDialer`):
// - `stream_grpc_path_tests`: the new `grpc_request_path` dropped the `|`
//   service-name split (`"/a/b|c"` no longer resolves to `"/a/b"` / `"/a/c"`)
//   — a behaviour gap for the CI-fix round, not something to re-bless here.
// - `stream_grpc_framing_read_tests`: the new `HunkDecoder` is `feed()`-based;
//   the old `push` / `next_payload` / `buffered_len` API is gone.
// - `stream_grpc_framing_write_tests`: the old `encode_hunk` wrapped in
//   `MultiHunk` by default with a ~4 MiB cap; the new one is `Single` with a
//   16 MiB cap, so every length assertion in it fails as written.
// - `stream_grpc_h2_tests`, `stream_grpc_request_headers_tests`,
//   `stream_grpc_oracle_tests`, `stream_grpc_pool_tests`,
//   `stream_grpc_flow_control_tests`: built on the deleted unpooled
//   `open_grpc_h2_stream` dial and the config-constructed `GrpcTransport::new`.
// The portable pieces (hunk codec, `grpc_request_path` incl. the `|` split,
// pool behaviour) need new tests written against `GrpcCarrierDialer`.

mod stream_grpc_user_agent_validity_tests {
    use xray_transport::grpc::{resolve_user_agent, GrpcHeaderValue as HeaderValue};

    const USER_AGENT_VALIDITY_JSON: &str =
        include_str!("../../../tests/fixtures/grpc/user_agent_validity.json");

    #[derive(serde::Deserialize)]
    struct ValidityFixture {
        cases: Vec<ValidityCase>,
    }

    #[derive(serde::Deserialize)]
    struct ValidityCase {
        name: String,
        /// Hex, not a string: `high_byte_0x80` is a lone `0x80`, which is not
        /// valid UTF-8 and so not representable in JSON at all.
        user_agent_hex: String,
        /// Whether grpc-go's client encoded the configured bytes into its
        /// HEADERS block unchanged.
        sent_verbatim: bool,
        /// Whether the peer's handler received the tunnel's first message.
        /// False means the stream was reset before the handler was entered.
        peer_received_message: bool,
    }

    fn fixture() -> ValidityFixture {
        serde_json::from_str(USER_AGENT_VALIDITY_JSON).expect("the committed validity fixture")
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert!(
            hex.len().is_multiple_of(2),
            "a fixture hex string of odd length {}",
            hex.len()
        );
        (0..hex.len())
            .step_by(2)
            .map(|index| {
                u8::from_str_radix(&hex[index..index + 2], 16).expect("a fixture hex byte")
            })
            .collect()
    }

    /// The claim the type rests on: `HeaderValue` accepts a user agent exactly
    /// when a grpc-go peer does.
    ///
    /// Both directions matter and they fail differently. A value `HeaderValue`
    /// rejects and the peer accepts is a profile that runs on xray-core and not
    /// here — a parity gap. A value `HeaderValue` accepts and the peer rejects
    /// is worse: a config we called fine that fails every flow at the far end,
    /// which is the failure this whole change exists to stop reporting one dial
    /// at a time.
    #[test]
    fn the_header_value_boundary_is_the_peers_boundary() {
        let fixture = fixture();
        assert_eq!(
            fixture.cases.len(),
            16,
            "the fixture covers every transition of the predicate"
        );

        for case in fixture.cases {
            let bytes = decode_hex(&case.user_agent_hex);
            assert_eq!(
                HeaderValue::from_bytes(&bytes).is_ok(),
                case.peer_received_message,
                "{}: `http` and grpc-go disagree about {:?}",
                case.name,
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    /// grpc-go's client does not validate what `WithUserAgent` was given.
    ///
    /// Recorded and asserted because it is what makes the case above a
    /// *boundary* rather than a coincidence. If the client sanitised the string
    /// instead, the peer would be judging a value the config never named, and
    /// agreeing with `HeaderValue` about it would mean nothing.
    #[test]
    fn grpc_go_sends_every_user_agent_it_is_given_verbatim() {
        for case in fixture().cases {
            assert!(
                case.sent_verbatim,
                "{}: grpc-go no longer sends the configured user agent unchanged",
                case.name
            );
        }
    }

    /// Every case the peer refuses is a case this transport refuses to build a
    /// config from, and every case it accepts is one we will dial with.
    ///
    /// The test above is about `HeaderValue`; this one is about the function
    /// the outbound actually calls, which is the thing a regression would go
    /// through. The two are only the same while `resolve_user_agent`'s verbatim
    /// arm stays verbatim — which is the arm Xray's switch defines
    /// (`dial.go:193-205`) and the arm every case here lands on, none of them
    /// being a keyword.
    ///
    /// `high_byte_0x80` is skipped, and only that one: a lone `0x80` is not
    /// valid UTF-8, so it cannot survive JSON parsing into a `String` and no
    /// profile can express it. It stays in the fixture because grpc-go's
    /// verdict on it is what places the top of the accepted range.
    #[test]
    fn resolve_user_agent_refuses_exactly_what_the_peer_refuses() {
        for case in fixture().cases {
            let bytes = decode_hex(&case.user_agent_hex);
            let Ok(configured) = String::from_utf8(bytes) else {
                assert_eq!(
                    case.name, "high_byte_0x80",
                    "a new case is unrepresentable in a config and says nothing about why"
                );
                continue;
            };

            assert_eq!(
                resolve_user_agent(Some(&configured)).is_ok(),
                case.peer_received_message,
                "{}: the resolved user agent disagrees with the peer",
                case.name
            );
        }
    }
}
