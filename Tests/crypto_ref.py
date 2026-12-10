"""Reference values for CryptoTest.dpr (requires: pip install pycryptodomex argon2-cffi)."""
import hashlib, hmac
from Cryptodome.Cipher import Salsa20, ChaCha20, AES
from argon2.low_level import hash_secret_raw, Type

def seq(n, s): return bytes((s + i) & 255 for i in range(n))
Z = bytes(200)
print('salsa20=' + Salsa20.new(seq(32, 1), seq(8, 100)).encrypt(Z).hex())
print('chacha20_12=' + ChaCha20.new(key=seq(32, 1), nonce=seq(12, 50)).encrypt(Z).hex())
print('chacha20_8=' + ChaCha20.new(key=seq(32, 1), nonce=seq(8, 50)).encrypt(Z).hex())
print('hmac=' + hmac.new(seq(100, 3), b'hello world', 'sha256').hexdigest())
print('hmac_short=' + hmac.new(b'key', b'The quick brown fox', 'sha256').hexdigest())
print('blake2b_abc=' + hashlib.blake2b(b'abc').hexdigest())
print('blake2b_empty=' + hashlib.blake2b(b'', digest_size=32).hexdigest())
print('blake2b_300=' + hashlib.blake2b(seq(300, 0)).hexdigest())
print('blake2b_128=' + hashlib.blake2b(seq(128, 0)).hexdigest())
P, S = b'password', b'somesaltsomesalt'
def a(t, tc, m, p, ln, ty, v=0x13, **kw):
    return hash_secret_raw(P, S, tc, m, p, ln, ty, v, **kw).hex()
print('argon2d_13=' + a(0, 3, 64, 2, 32, Type.D))
print('argon2id_13=' + a(0, 3, 64, 2, 32, Type.ID))
print('argon2i_13=' + a(0, 2, 256, 4, 32, Type.I))
print('argon2d_10=' + a(0, 2, 32, 1, 32, Type.D, 0x10))
print('argon2id_big=' + a(0, 4, 4096, 3, 64, Type.ID))
k = seq(32, 0)
e = AES.new(seq(32, 100), AES.MODE_ECB)
for _ in range(1000): k = e.encrypt(k)
print('aeskdf=' + hashlib.sha256(k).hexdigest())
