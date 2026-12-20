"""Unit test cho JA3/JA3N/JA4 theo đặc tả gốc."""
import hashlib

from conftest import build_client_hello, ext, sni_ext, u16list
from ja3lab import fingerprints as fp
from ja3lab.tls import Hello, parse_client_hello


def _hello(**kw) -> Hello:
    base = dict(is_server=False, legacy_version=769,
                ciphers=[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
                compression=[0], extensions=[0, 10, 11], groups=[23, 24, 25],
                ec_point_formats=[0])
    base.update(kw)
    return Hello(**base)


def test_ja3_reference_vector_from_salesforce_readme():
    # Ví dụ trong README của salesforce/ja3
    h = _hello()
    digest, s = fp.ja3(h)
    assert s == "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    assert digest == "ada70206e40642a3e4461f35503241d5"


def test_ja3_ignores_grease_everywhere():
    plain = _hello()
    greased = _hello(ciphers=[0x0A0A] + plain.ciphers, extensions=[0x1A1A] + plain.extensions + [0xFAFA],
                     groups=[0x2A2A] + plain.groups)
    assert fp.ja3(plain) == fp.ja3(greased)
    assert fp.ja4(plain) == fp.ja4(greased)


def test_ja3n_is_invariant_to_extension_permutation_but_ja3_is_not():
    a = _hello(extensions=[0, 10, 11, 13, 16, 43])
    b = _hello(extensions=[43, 16, 0, 13, 11, 10])
    assert fp.ja3(a)[0] != fp.ja3(b)[0]
    assert fp.ja3n(a)[0] == fp.ja3n(b)[0]
    assert fp.ja4(a) == fp.ja4(b)


def test_ja4_is_invariant_to_cipher_order_but_ja3_is_not():
    a = _hello(ciphers=[4865, 4866, 49195])
    b = _hello(ciphers=[49195, 4865, 4866])
    assert fp.ja3(a)[0] != fp.ja3(b)[0]
    assert fp.ja4(a) == fp.ja4(b)


def test_ja4_a_section_fields():
    body = build_client_hello(
        version=0x0303, ciphers=[0x0A0A, 0x1301, 0x1302, 0xC02F],
        exts=[ext(0x2A2A, b""), sni_ext(), ext(16, u16list([]) if False else b"\x00\x03\x02h2"),
              ext(43, b"\x04\x03\x04\x03\x03"), ext(13, u16list([0x0403, 0x0804]))])
    h = parse_client_hello(body)
    parts = fp.ja4_parts(h)
    # t (TCP) 13 (supported_versions max) d (có SNI) 03 cipher 04 ext (bỏ GREASE) h2
    assert parts["ja4_a"] == "t13d0304h2"
    # phần b = sha256 của cipher đã sắp xếp dạng hex
    assert parts["ja4"].split("_")[1] == hashlib.sha256(b"1301,1302,c02f").hexdigest()[:12]
    # phần c: bỏ SNI(0000) + ALPN(0010), sắp xếp, nối sig_alg theo thứ tự gốc
    assert parts["ja4_r"].split("_", 2)[2] == "000d,002b_0403,0804"


def test_ja4_no_extensions_and_no_sni():
    h = parse_client_hello(build_client_hello(version=0x0301, ciphers=[0x002F], exts=None))
    assert fp.ja4(h) == "t10i010000_" + hashlib.sha256(b"002f").hexdigest()[:12] + "_000000000000"
    assert fp.ja3(h)[1] == "769,47,,,"


def test_ja4_alpn_non_ascii_uses_9():
    h = _hello(alpn=[b"\xabc\xcd"], extensions=[16])
    assert fp.ja4_parts(h)["ja4_a"].endswith("99")
