//! Destination classification shared by native and WebAssembly callers.
//!
//! Pure `std::net`, no I/O. Egress checks in the runtime and the wasm binding classify every
//! peer-supplied address through these functions so both sides agree on what is never dialed.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

/// Cloud metadata host name that is never dialed.
pub const METADATA_HOSTNAME: &str = "metadata.google.internal";

/// Destination class of one canonical address (IPv6 forms with a fixed IPv4 embedding are
/// classified by the embedded address: mapped, translated, compatible, NAT64 `64:ff9b::/96`
/// and 6to4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestClass {
    /// Never dialed: unspecified, multicast, broadcast, link-local, `0.0.0.0/8`,
    /// `240.0.0.0/4`, cloud metadata, site-local `fec0::/10`, local-use NAT64
    /// `64:ff9b:1::/48` and Teredo `2001::/32`.
    Blocked,
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// RFC 1918, IPv6 ULA `fc00::/7`.
    Lan,
    /// RFC 6598 `100.64.0.0/10`.
    Overlay,
    /// Anything else.
    Public,
}

/// The IPv4 address an IPv6 form embeds, so a destination is classified by the IPv4 address a
/// translator or tunnel would reach. Each prefix below has a fixed embedding:
///
/// - IPv4-mapped `::ffff:0:0/96` and IPv4-translated `::ffff:0:0:0/96` (RFC 4291, RFC 2765);
/// - IPv4-compatible `::/96` (deprecated, RFC 4291) except `::` and `::1`;
/// - NAT64 well-known `64:ff9b::/96` (RFC 6052): DNS64 networks synthesize these for every
///   IPv4-only name, so the embedded address is classified rather than the prefix blocked;
/// - 6to4 `2002::/16` (RFC 3056, deprecated by RFC 7526): bits 16..48 name the IPv4 relay
///   endpoint, so a 6to4 address of a public host stays usable.
///
/// The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) has an operator-chosen RFC 6052
/// prefix length, so its embedded IPv4 address cannot be located; [`classify_destination`]
/// blocks that prefix outright, as it does Teredo `2001::/32`, whose embedded IPv4 address is
/// obfuscated and not trustworthy.
#[must_use]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else {
        return ip;
    };
    let s = v6.segments();
    let tail = || {
        let [a, b] = s[6].to_be_bytes();
        let [c, d] = s[7].to_be_bytes();
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    };
    match s {
        [0, 0, 0, 0, 0, 0xffff, _, _]
        | [0, 0, 0, 0, 0xffff, 0, _, _]
        | [0x0064, 0xff9b, 0, 0, 0, 0, _, _] => tail(),
        [0, 0, 0, 0, 0, 0, hi, lo] if hi != 0 || lo > 1 => tail(),
        [0x2002, hi, lo, ..] => {
            let [a, b] = hi.to_be_bytes();
            let [c, d] = lo.to_be_bytes();
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        _ => ip,
    }
}

/// Classifies `ip` into its [`DestClass`].
#[must_use]
pub fn classify_destination(ip: IpAddr) -> DestClass {
    let ip = canonical_ip(ip);
    if is_metadata_or_link_local_ip(ip) {
        return DestClass::Blocked;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_multicast() || v4.is_broadcast() || o[0] == 0 || o[0] >= 240 {
                DestClass::Blocked
            } else if v4.is_loopback() {
                DestClass::Loopback
            } else if v4.is_private() {
                DestClass::Lan
            } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                DestClass::Overlay
            } else {
                DestClass::Public
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
            let site_local = (s[0] & 0xffc0) == 0xfec0;
            let teredo = s[0] == 0x2001 && s[1] == 0;
            if v6.is_multicast() || nat64_local || site_local || teredo {
                DestClass::Blocked
            } else if v6.is_loopback() {
                DestClass::Loopback
            } else if (s[0] & 0xfe00) == 0xfc00 {
                DestClass::Lan
            } else {
                DestClass::Public
            }
        }
    }
}

/// Returns `true` if `ip` is a cloud metadata, link-local, or unspecified address. The five
/// fixed IPv4 embeddings of [`canonical_ip`] are unwrapped first.
#[must_use]
pub fn is_metadata_or_link_local_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
    }
}

/// Returns `true` if `ip` is private, loopback, link-local, CGNAT, documentation, multicast, or
/// reserved. IPv6 forms with a fixed IPv4 embedding are judged by the embedded address. It does
/// not cover `64:ff9b:1::/48` or Teredo `2001::/32`; only [`classify_destination`] blocks those.
#[must_use]
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    if is_metadata_or_link_local_ip(ip) {
        return true;
    }
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || oct[0] == 0
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
                || oct[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                || segs == [0, 0, 0, 0, 0, 0, 0, 0]
        }
    }
}

/// `true` for an address a peer-supplied hint may use only when private addresses are allowed:
/// anything but [`DestClass::Public`] (so IPv6 forms embedding loopback, LAN or CGNAT addresses
/// count), plus documentation and reserved space.
#[must_use]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    classify_destination(ip) != DestClass::Public || is_private_or_reserved_ip(ip)
}

/// Strict host-local test: `127.0.0.0/8`, `::1` and the IPv4-mapped `::ffff:127.0.0.0/104`.
///
/// Unlike [`classify_destination`], the NAT64, 6to4, translated and compatible forms of a
/// loopback address are not host-local: those packets leave the host toward a gateway. Every
/// decision about the local host (cleartext `http://` and `ws://`, loopback-only webhooks) uses
/// this function.
#[must_use]
pub fn is_host_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn strip_host_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed)
}

/// Returns `true` if `host` refers to loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, or `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let bare = strip_host_brackets(host).trim_end_matches('.');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return is_host_local_ip(ip);
    }
    let suffix = b".localhost";
    let bare_bytes = bare.as_bytes();
    bare.eq_ignore_ascii_case("localhost")
        || (bare_bytes.len() > suffix.len()
            && bare_bytes[bare_bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
}

/// Returns `true` if `host` is the cloud metadata host name, ignoring brackets, trailing dots
/// and ASCII case.
#[must_use]
pub fn is_metadata_hostname(host: &str) -> bool {
    strip_host_brackets(host)
        .trim_end_matches('.')
        .eq_ignore_ascii_case(METADATA_HOSTNAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect(raw)
    }

    /// Pre-extraction runtime semantics (`egress.rs`, `providers/mod.rs`, `p2p.rs`), kept as an
    /// oracle so the move is provably behaviour-preserving.
    mod legacy {
        use super::*;

        pub fn mapped_only(ip: IpAddr) -> IpAddr {
            match ip {
                IpAddr::V4(v4) => IpAddr::V4(v4),
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(v6),
                },
            }
        }

        pub fn metadata_or_link_local(ip: IpAddr) -> bool {
            match mapped_only(ip) {
                IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
                IpAddr::V6(v6) => {
                    v6.is_unspecified()
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                        || v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                }
            }
        }

        pub fn private_or_reserved(ip: IpAddr) -> bool {
            if metadata_or_link_local(ip) {
                return true;
            }
            match mapped_only(ip) {
                IpAddr::V4(v4) => {
                    let oct = v4.octets();
                    v4.is_private()
                        || v4.is_loopback()
                        || v4.is_broadcast()
                        || v4.is_multicast()
                        || v4.is_documentation()
                        || oct[0] == 0
                        || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
                        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                        || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
                        || oct[0] >= 240
                }
                IpAddr::V6(v6) => {
                    let segs = v6.segments();
                    v6.is_loopback()
                        || v6.is_multicast()
                        || (segs[0] & 0xfe00) == 0xfc00
                        || (segs[0] & 0xffc0) == 0xfe80
                        || (segs[0] & 0xffc0) == 0xfec0
                        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                        || segs == [0, 0, 0, 0, 0, 0, 0, 0]
                }
            }
        }

        pub fn canonical(ip: IpAddr) -> IpAddr {
            let IpAddr::V6(v6) = ip else {
                return ip;
            };
            let s = v6.segments();
            let tail = || {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            };
            match s {
                [0, 0, 0, 0, 0, 0xffff, _, _]
                | [0, 0, 0, 0, 0xffff, 0, _, _]
                | [0x0064, 0xff9b, 0, 0, 0, 0, _, _] => tail(),
                [0, 0, 0, 0, 0, 0, hi, lo] if hi != 0 || lo > 1 => tail(),
                [0x2002, hi, lo, ..] => {
                    let [a, b] = hi.to_be_bytes();
                    let [c, d] = lo.to_be_bytes();
                    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
                }
                _ => ip,
            }
        }

        pub fn classify(ip: IpAddr) -> DestClass {
            let ip = canonical(ip);
            if metadata_or_link_local(ip) {
                return DestClass::Blocked;
            }
            match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    if v4.is_multicast() || v4.is_broadcast() || o[0] == 0 || o[0] >= 240 {
                        DestClass::Blocked
                    } else if v4.is_loopback() {
                        DestClass::Loopback
                    } else if v4.is_private() {
                        DestClass::Lan
                    } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                        DestClass::Overlay
                    } else {
                        DestClass::Public
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.segments();
                    let nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
                    let site_local = (s[0] & 0xffc0) == 0xfec0;
                    let teredo = s[0] == 0x2001 && s[1] == 0;
                    if v6.is_multicast() || nat64_local || site_local || teredo {
                        DestClass::Blocked
                    } else if v6.is_loopback() {
                        DestClass::Loopback
                    } else if (s[0] & 0xfe00) == 0xfc00 {
                        DestClass::Lan
                    } else {
                        DestClass::Public
                    }
                }
            }
        }

        pub fn non_public(ip: IpAddr) -> bool {
            classify(ip) != DestClass::Public || private_or_reserved(ip)
        }

        pub fn loopback_host(host: &str) -> bool {
            let bare = strip_host_brackets(host).trim_end_matches('.');
            if let Ok(ip) = bare.parse::<IpAddr>() {
                return match mapped_only(ip) {
                    IpAddr::V4(v4) => v4.is_loopback(),
                    IpAddr::V6(v6) => v6.is_loopback(),
                };
            }
            let suffix = b".localhost";
            let b = bare.as_bytes();
            bare.eq_ignore_ascii_case("localhost")
                || (b.len() > suffix.len()
                    && b[b.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
        }
    }

    fn corpus() -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        let v4_edges: &[[u8; 4]] = &[
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [1, 1, 1, 1],
            [8, 8, 8, 8],
            [10, 1, 2, 3],
            [100, 63, 255, 255],
            [100, 64, 0, 1],
            [100, 127, 255, 254],
            [100, 128, 0, 1],
            [127, 0, 0, 1],
            [127, 9, 9, 9],
            [169, 254, 169, 254],
            [172, 15, 0, 1],
            [172, 16, 0, 1],
            [172, 31, 255, 255],
            [172, 32, 0, 1],
            [192, 0, 0, 1],
            [192, 0, 2, 1],
            [192, 168, 1, 20],
            [198, 17, 0, 1],
            [198, 18, 0, 1],
            [198, 19, 255, 255],
            [198, 20, 0, 1],
            [198, 51, 100, 9],
            [203, 0, 113, 7],
            [224, 0, 0, 1],
            [239, 255, 255, 255],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
        ];
        for o in v4_edges {
            out.push(IpAddr::V4(Ipv4Addr::from(*o)));
        }
        for o in v4_edges {
            let [a, b, c, d] = *o;
            let hi = u16::from_be_bytes([a, b]);
            let lo = u16::from_be_bytes([c, d]);
            for s in [
                [0, 0, 0, 0, 0, 0xffff, hi, lo],
                [0, 0, 0, 0, 0xffff, 0, hi, lo],
                [0x64, 0xff9b, 0, 0, 0, 0, hi, lo],
                [0x64, 0xff9b, 1, 0, 0, 0, hi, lo],
                [0, 0, 0, 0, 0, 0, hi, lo],
                [0x2002, hi, lo, 0, 0, 0, 0, 1],
            ] {
                out.push(IpAddr::V6(s.into()));
            }
        }
        for raw in [
            "::",
            "::1",
            "::2",
            "ff02::1",
            "fe80::1",
            "fec0::1",
            "feff::1",
            "fc00::1",
            "fd34::9",
            "fd00:ec2::254",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1::1",
            "2001:db8::1",
            "2001:4860::1",
            "100::1",
            "100:0:0:1::1",
            "2606:4700::1",
        ] {
            out.push(ip(raw));
        }
        out
    }

    #[test]
    fn classify_and_hostname_predicates_match_the_previous_runtime_semantics() {
        for ip in corpus() {
            assert_eq!(
                classify_destination(ip),
                legacy::classify(ip),
                "classify {ip}"
            );
        }
        for host in [
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "x.LocalHost.",
            ".localhost",
            "example.com",
            "127.0.0.1",
            "127.9.9.9",
            "[::1]",
            "::1",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "::ffff:0:7f00:1",
            "::7f00:1",
            "10.0.0.1",
            "8.8.8.8",
            "",
            "  localhost  ",
        ] {
            assert_eq!(
                is_loopback_host(host),
                legacy::loopback_host(host),
                "host {host:?}"
            );
        }
    }

    #[test]
    fn metadata_and_reserved_predicates_differ_only_for_the_stricter_embeddings() {
        let mut stricter = 0;
        for ip in corpus() {
            let embedded = legacy::canonical(ip);
            let plain = embedded == ip || legacy::mapped_only(ip) == embedded;
            if plain {
                assert_eq!(
                    is_metadata_or_link_local_ip(ip),
                    legacy::metadata_or_link_local(ip),
                    "meta {ip}"
                );
                assert_eq!(
                    is_private_or_reserved_ip(ip),
                    legacy::private_or_reserved(ip),
                    "reserved {ip}"
                );
                assert_eq!(
                    is_non_public_ip(ip),
                    legacy::non_public(ip),
                    "non_public {ip}"
                );
            } else {
                // Stricter: judged as the embedded IPv4 address, never the raw IPv6 form.
                assert_eq!(
                    is_metadata_or_link_local_ip(ip),
                    legacy::metadata_or_link_local(embedded),
                    "meta {ip}"
                );
                assert_eq!(
                    is_private_or_reserved_ip(ip),
                    legacy::private_or_reserved(embedded),
                    "reserved {ip}"
                );
                if is_metadata_or_link_local_ip(ip) != legacy::metadata_or_link_local(ip)
                    || is_private_or_reserved_ip(ip) != legacy::private_or_reserved(ip)
                {
                    stricter += 1;
                }
                // A destination that was non-public stays non-public.
                assert!(
                    !legacy::non_public(ip) || is_non_public_ip(ip),
                    "non_public {ip}"
                );
            }
        }
        assert!(stricter > 0, "corpus must exercise the stricter embeddings");
    }

    #[test]
    fn destination_classes_follow_the_spec_table() {
        let cases: &[(&str, DestClass)] = &[
            ("0.0.0.0", DestClass::Blocked),
            ("0.1.2.3", DestClass::Blocked),
            ("224.0.0.1", DestClass::Blocked),
            ("255.255.255.255", DestClass::Blocked),
            ("240.0.0.1", DestClass::Blocked),
            ("169.254.169.254", DestClass::Blocked),
            ("::", DestClass::Blocked),
            ("ff02::1", DestClass::Blocked),
            ("fe80::1", DestClass::Blocked),
            ("fd00:ec2::254", DestClass::Blocked),
            ("::ffff:169.254.1.1", DestClass::Blocked),
            ("127.0.0.1", DestClass::Loopback),
            ("127.9.9.9", DestClass::Loopback),
            ("::1", DestClass::Loopback),
            ("::ffff:127.0.0.1", DestClass::Loopback),
            ("10.1.2.3", DestClass::Lan),
            ("172.16.0.1", DestClass::Lan),
            ("192.168.1.20", DestClass::Lan),
            ("fd34::9", DestClass::Lan),
            ("100.64.0.1", DestClass::Overlay),
            ("100.127.255.254", DestClass::Overlay),
            ("100.128.0.1", DestClass::Public),
            ("203.0.113.7", DestClass::Public),
            ("2001:db8::1", DestClass::Public),
            ("2001:4860::1", DestClass::Public),
            ("2001:1::1", DestClass::Public),
            ("2001::1", DestClass::Blocked),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", DestClass::Blocked),
            ("64:ff9b::a9fe:a9fe", DestClass::Blocked),
            ("64:ff9b::f000:1", DestClass::Blocked),
            ("64:ff9b::7f00:1", DestClass::Loopback),
            ("64:ff9b::c0a8:101", DestClass::Lan),
            ("64:ff9b::cb00:7107", DestClass::Public),
            ("::ffff:0:a9fe:a9fe", DestClass::Blocked),
            ("::a9fe:a9fe", DestClass::Blocked),
            ("::7f00:1", DestClass::Loopback),
            ("::2", DestClass::Blocked),
            ("2002:a9fe:a9fe::1", DestClass::Blocked),
            ("2002:a00:1::1", DestClass::Lan),
            ("2002:cb00:7107::1", DestClass::Public),
            ("64:ff9b:1::cb00:7107", DestClass::Blocked),
            ("fec0::1", DestClass::Blocked),
            ("feff::1", DestClass::Blocked),
        ];
        for (raw, want) in cases {
            assert_eq!(classify_destination(ip(raw)), *want, "{raw}");
        }
    }

    #[test]
    fn non_public_covers_documentation_and_reserved_space() {
        for raw in [
            "192.0.2.1",
            "203.0.113.7",
            "198.18.0.1",
            "2001:db8::1",
            "100::1",
            "100.64.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::cb00:7107",
        ] {
            assert!(is_non_public_ip(ip(raw)), "{raw}");
        }
        for raw in [
            "8.8.8.8",
            "2001:4860::1",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_non_public_ip(ip(raw)), "{raw}");
        }
        assert!(is_metadata_or_link_local_ip(ip("64:ff9b::a9fe:a9fe")));
        assert!(is_private_or_reserved_ip(ip("64:ff9b::cb00:7107")));
    }

    #[test]
    fn host_local_is_strict_about_embedded_loopback() {
        for raw in [
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "::ffff:0:7f00:1",
            "::7f00:1",
        ] {
            assert!(!is_host_local_ip(ip(raw)), "{raw}");
            assert!(!is_loopback_host(raw), "{raw}");
        }
        for raw in [
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:127.255.255.255",
        ] {
            assert!(is_host_local_ip(ip(raw)), "{raw}");
            assert!(is_loopback_host(raw), "{raw}");
        }
    }

    #[test]
    fn host_local_excludes_the_address_just_outside_loopback() {
        assert!(!is_host_local_ip(ip("::ffff:128.0.0.1")));
        assert!(!is_host_local_ip(ip("128.0.0.1")));
    }

    #[test]
    fn metadata_hostname_ignores_case_brackets_and_trailing_dots() {
        for host in [
            "metadata.google.internal",
            "Metadata.Google.Internal.",
            "[metadata.google.internal]",
        ] {
            assert!(is_metadata_hostname(host), "{host}");
        }
        for host in ["metadata.google.internal.evil.com", "google.internal", ""] {
            assert!(!is_metadata_hostname(host), "{host}");
        }
    }
}
