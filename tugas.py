"""
RSA From Scratch (Educational Demo)

- No instant crypto libraries used.
- Shows: Key Generation, Encryption, Decryption step-by-step.
- WARNING: This is NOT secure for real-world use (small primes, no padding).
"""

from __future__ import annotations
from typing import Tuple, List
import random
import math


# -----------------------------
# Basic number theory helpers
# -----------------------------

def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended GCD: returns (g, x, y) such that ax + by = g = gcd(a,b)."""
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return (g, x, y)


def modinv(e: int, phi: int) -> int:
    """Modular inverse d = e^-1 mod phi."""
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError("modinv does not exist because gcd(e, phi) != 1")
    return x % phi


def modexp(base: int, exp: int, mod: int) -> int:
    """Fast modular exponentiation: (base^exp) % mod."""
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


# -----------------------------
# Prime utilities (simple)
# -----------------------------

def is_prime(n: int) -> bool:
    """Simple primality test suitable for small demo numbers."""
    if n <= 1:
        return False
    if n <= 3:
        return True
    if n % 2 == 0:
        return False
    r = int(math.isqrt(n))
    for i in range(3, r + 1, 2):
        if n % i == 0:
            return False
    return True


def generate_small_prime(start: int = 200, end: int = 500) -> int:
    """Generate a small prime for demonstration."""
    while True:
        candidate = random.randint(start, end)
        if is_prime(candidate):
            return candidate


# -----------------------------
# RSA core
# -----------------------------

def rsa_keygen(p: int | None = None, q: int | None = None, prefer_e: int = 65537, verbose: bool = True):
    """
    Generate RSA keys:
    1) Choose primes p, q
    2) n = p*q
    3) phi = (p-1)(q-1)
    4) choose e with gcd(e, phi)=1
    5) compute d = e^-1 mod phi
    """
    if p is None:
        p = generate_small_prime()
    if q is None:
        q = generate_small_prime()
    while q == p:
        q = generate_small_prime()

    if not is_prime(p) or not is_prime(q):
        raise ValueError("p and q must be prime (for this demo).")

    n = p * q
    phi = (p - 1) * (q - 1)

    # Choose e
    e = prefer_e
    if e <= 1 or e >= phi or math.gcd(e, phi) != 1:
        # fallback: find a small odd e
        e = 3
        while e < phi and math.gcd(e, phi) != 1:
            e += 2

    d = modinv(e, phi)

    if verbose:
        print("=== RSA KEY GENERATION ===")
        print(f"p   = {p}")
        print(f"q   = {q}")
        print(f"n   = p*q = {n}")
        print(f"phi = (p-1)(q-1) = {phi}")
        print(f"e   = {e}  (must satisfy gcd(e, phi)=1)")
        print(f"d   = e^-1 mod phi = {d}")
        print("Public Key : (e, n)")
        print("Private Key: (d, n)")
        print()

    return (e, n), (d, n), (p, q, phi)


def encode_message_to_ints(msg: str) -> List[int]:
    """Encode string to list of integers (bytes)."""
    data = msg.encode("utf-8")
    return list(data)


def decode_ints_to_message(ints: List[int]) -> str:
    """Decode list of integers (bytes) back to string."""
    data = bytes(ints)
    return data.decode("utf-8", errors="replace")


def rsa_encrypt_bytes(plain_ints: List[int], pubkey: Tuple[int, int], verbose: bool = True) -> List[int]:
    """Encrypt list of byte-integers with RSA: c = m^e mod n."""
    e, n = pubkey
    cipher = []

    if verbose:
        print("=== ENCRYPTION ===")
        print("Formula: c = m^e mod n")
        print(f"Using public key (e={e}, n={n})")
        print()

    for idx, m in enumerate(plain_ints):
        if m >= n:
            raise ValueError("For this simple byte-wise demo, each m must be < n. Use bigger primes.")
        c = modexp(m, e, n)
        cipher.append(c)
        if verbose:
            print(f"[{idx}] m={m} -> c = {m}^{e} mod {n} = {c}")

    if verbose:
        print()
        print("Ciphertext (as integers):")
        print(cipher)
        print()

    return cipher


def rsa_decrypt_bytes(cipher_ints: List[int], privkey: Tuple[int, int], verbose: bool = True) -> List[int]:
    """Decrypt list of integers with RSA: m = c^d mod n."""
    d, n = privkey
    plain = []

    if verbose:
        print("=== DECRYPTION ===")
        print("Formula: m = c^d mod n")
        print(f"Using private key (d={d}, n={n})")
        print()

    for idx, c in enumerate(cipher_ints):
        m = modexp(c, d, n)
        plain.append(m)
        if verbose:
            print(f"[{idx}] c={c} -> m = {c}^{d} mod {n} = {m}")

    if verbose:
        print()
        print("Recovered plaintext bytes (ints):")
        print(plain)
        print()

    return plain


# -----------------------------
# Demo runner
# -----------------------------

def demo_rsa(message: str, p: int | None = None, q: int | None = None, verbose: bool = True):
    pub, priv, extra = rsa_keygen(p=p, q=q, verbose=verbose)
    e, n = pub
    d, _ = priv

    # Encode
    plain_ints = encode_message_to_ints(message)
    if verbose:
        print("=== PLAINTEXT ENCODING ===")
        print(f"Message: {message!r}")
        print("UTF-8 bytes as ints:")
        print(plain_ints)
        print()
        print(f"Check constraint for this demo: max(byte)={max(plain_ints)} must be < n={n}")
        print()

    # Encrypt
    cipher_ints = rsa_encrypt_bytes(plain_ints, pub, verbose=verbose)

    # Decrypt
    recovered_ints = rsa_decrypt_bytes(cipher_ints, priv, verbose=verbose)
    recovered_message = decode_ints_to_message(recovered_ints)

    if verbose:
        print("=== RESULT ===")
        print(f"Original : {message!r}")
        print(f"Recovered: {recovered_message!r}")
        print()

    return {
        "public_key": pub,
        "private_key": priv,
        "cipher_ints": cipher_ints,
        "recovered_message": recovered_message,
        "extra": extra
    }


if __name__ == "__main__":
    # You can change the message here
    msg = "Halo RSA!"

    # For repeatable demos (optional): fix p and q
    # Example primes (both prime):
    # p, q = 311, 353
    p, q = None, None  # auto-generate small primes

    demo_rsa(msg, p=p, q=q, verbose=True)