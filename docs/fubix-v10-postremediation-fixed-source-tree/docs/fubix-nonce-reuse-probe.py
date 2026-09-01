#!/usr/bin/env python3
import ctypes, ctypes.util, hashlib, hmac

lib = ctypes.cdll.LoadLibrary(ctypes.util.find_library('sodium'))
assert lib.sodium_init() >= 0
enc = lib.crypto_aead_xchacha20poly1305_ietf_encrypt
enc.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
enc.restype = ctypes.c_int

def hkdf_expand_sha256(prk: bytes, info: bytes, n: int) -> bytes:
    out = b''; t = b''; counter = 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t; counter += 1
    return out[:n]

def seal(repo_key: bytes, aad: bytes, plaintext: bytes):
    okm = hkdf_expand_sha256(repo_key, b'fubix/aead-v2' + aad, 64)
    k_enc, k_com = okm[:32], okm[32:]
    nonce = bytes(24)
    out = ctypes.create_string_buffer(len(plaintext)+16)
    out_len = ctypes.c_ulonglong()
    rc = enc(out, ctypes.byref(out_len), plaintext, len(plaintext), aad, len(aad), None, nonce, k_enc)
    assert rc == 0 and out_len.value == len(plaintext)+16
    return k_com + out.raw[:out_len.value]

key = bytes(range(32))
aad = b'fubix/local-journal-v2'
p1 = b'operation=create; capability=SECRET-A; phase=1'.ljust(64, b' ')
p2 = b'operation=delete; capability=SECRET-B; phase=3'.ljust(64, b' ')
c1 = seal(key, aad, p1)
c2 = seal(key, aad, p2)
# Skip the 32-byte commitment. The next len(plaintext) bytes are stream-cipher ciphertext.
b1 = c1[32:32+len(p1)]
b2 = c2[32:32+len(p2)]
xor_cipher = bytes(a^b for a,b in zip(b1,b2))
xor_plain = bytes(a^b for a,b in zip(p1,p2))
print('same commitment:', c1[:32] == c2[:32])
print('C1 xor C2 == P1 xor P2:', xor_cipher == xor_plain)
# Known-plaintext recovery of p2 from p1 and both ciphertexts.
recovered_p2 = bytes(a^b^c for a,b,c in zip(p1,b1,b2))
print('recovered second plaintext exactly:', recovered_p2 == p2)
print('recovered:', recovered_p2.rstrip().decode())
