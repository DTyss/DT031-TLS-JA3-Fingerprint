"""Tên gọi một số giá trị TLS (IANA) để bảng diff drift dễ đọc."""

GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
          256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
          25497: "X25519Kyber768Draft00", 4588: "X25519MLKEM768", 4587: "SecP256r1MLKEM768",
          4589: "SecP384r1MLKEM1024", 512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
          22: "secp256k1", 21: "secp224r1", 19: "secp192r1"}

EXTENSIONS = {0: "server_name", 5: "status_request", 10: "supported_groups",
              11: "ec_point_formats", 13: "signature_algorithms", 15: "heartbeat", 16: "alpn",
              17: "status_request_v2", 18: "sct", 21: "padding", 22: "encrypt_then_mac",
              23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit",
              34: "delegated_credentials", 35: "session_ticket", 41: "pre_shared_key",
              42: "early_data", 43: "supported_versions", 44: "cookie",
              45: "psk_key_exchange_modes", 49: "post_handshake_auth",
              50: "signature_algorithms_cert", 51: "key_share", 13172: "next_protocol_negotiation",
              17513: "application_settings(old)", 17613: "application_settings",
              24: "token_binding", 40: "key_share(draft)", 30032: "channel_id", 65037: "encrypted_client_hello", 65281: "renegotiation_info"}

SIG_ALGS = {0x0201: "rsa_pkcs1_sha1", 0x0202: "dsa_sha1", 0x0203: "ecdsa_sha1",
            0x0401: "rsa_pkcs1_sha256", 0x0402: "dsa_sha256", 0x0403: "ecdsa_secp256r1_sha256",
            0x0501: "rsa_pkcs1_sha384", 0x0503: "ecdsa_secp384r1_sha384",
            0x0601: "rsa_pkcs1_sha512", 0x0603: "ecdsa_secp521r1_sha512",
            0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
            0x0807: "ed25519", 0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256",
            0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
            0x081A: "ecdsa_brainpoolP256r1tls13_sha256", 0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
            0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
            0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87"}

VERSIONS = {0x0304: "TLS1.3", 0x0303: "TLS1.2", 0x0302: "TLS1.1", 0x0301: "TLS1.0", 0x0300: "SSL3"}


def name(kind: str, v: int) -> str:
    table = {"groups": GROUPS, "extensions": EXTENSIONS, "versions": VERSIONS,
             "sig_algs": SIG_ALGS}.get(kind, {})
    if kind == "ciphers":
        return f"0x{v:04x}"
    if kind == "versions" and v >> 8 == 0x7F:
        return f"TLS1.3-draft{v & 0xFF}"
    if kind == "versions" and v >> 8 == 0x7E:
        return f"TLS1.3-experiment(0x{v:04x})"
    return table.get(v, f"0x{v:04x}")
