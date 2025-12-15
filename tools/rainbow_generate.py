#!/usr/bin/env python3
"""
rainbow_generate.py
Simple educational rainbow table generator for unsalted hashes.

It generates chains like:
    P0 -> h0 -> R0 -> P1 -> h1 -> R1 -> ... -> P_k

and stores only:
    P0 P_k

File format (.tbl):
    #algo=md5 charset=abc123 length=4 chain_len=1000
    start_plain end_plain
    start_plain2 end_plain2
    ...

This is mostly meant for small keyspaces (short, simple passwords).
"""

import argparse
import hashlib
import secrets
import time

SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512')


def hash_with_algo(algo: str, data: bytes) -> str:
    if algo not in SUPPORTED:
        raise ValueError("Unsupported algorithm: " + algo)
    h = getattr(hashlib, algo)()
    h.update(data)
    return h.hexdigest()


def reduction(hash_hex: str, step: int, charset: str, length: int) -> str:
    """
    Simple reduction function:
      - Interpret the hash as a big integer.
      - Add the step index (so each column uses a slightly different reduction).
      - Convert to base len(charset) and map digits to characters.
    Returns a plaintext of fixed length over the given charset.
    """
    n = int(hash_hex, 16) + step
    base = len(charset)
    chars = []
    for _ in range(length):
        n, idx = divmod(n, base)
        chars.append(charset[idx])
    return ''.join(chars)


def random_plain(charset: str, length: int) -> str:
    """Generate a random plaintext of given length from charset."""
    return ''.join(secrets.choice(charset) for _ in range(length))


def generate_rainbow_table(algo: str,
                           charset: str,
                           pwd_len: int,
                           chain_length: int,
                           chain_count: int,
                           outfile: str):
    """
    Core generator:
      - Write a header line with meta info.
      - For each chain:
          pick random start P0
          repeat chain_length times: H = hash(P), P = R(H, step)
          store "P0 P_end"
    """
    start_time = time.time()

    with open(outfile, 'w', encoding='utf-8') as f:
        # write header for rainbow.py to read
        f.write(f"#algo={algo} charset={charset} length={pwd_len} chain_len={chain_length}\n")

        for i in range(chain_count):
            # choose random start value
            start_plain = random_plain(charset, pwd_len)
            p = start_plain

            # build the chain
            for step in range(chain_length):
                h = hash_with_algo(algo, p.encode())
                p = reduction(h, step, charset, pwd_len)

            end_plain = p
            # space-separated (NOT colon) to match rainbow.py
            f.write(f"{start_plain} {end_plain}\n")

            if (i + 1) % 1000 == 0 or i == chain_count - 1:
                elapsed = time.time() - start_time
                print(f"[+] Generated {i+1}/{chain_count} chains in {elapsed:.1f}s")

    total_elapsed = time.time() - start_time
    print(f"\n[+] Finished rainbow table generation.")
    print(f"    Chains       : {chain_count}")
    print(f"    Chain length : {chain_length}")
    print(f"    Total time   : {total_elapsed:.2f}s")
    print(f"    Output file  : {outfile}")


def main():
    parser = argparse.ArgumentParser(description="Simple rainbow table generator (educational)")
    parser.add_argument(
        '--algo', choices=SUPPORTED, default='md5',
        help='Hash algorithm (default: md5)'
    )
    parser.add_argument(
        '--charset', default='abcdefghijklmnopqrstuvwxyz0123456789',
        help='Characters allowed in plaintexts (default: lowercase+digits)'
    )
    parser.add_argument(
        '--length', type=int, default=4,
        help='Fixed plaintext length (default: 4)'
    )
    parser.add_argument(
        '--chain-length', type=int, default=1000,
        help='Number of hash->reduction steps per chain (default: 1000)'
    )
    parser.add_argument(
        '--chain-count', type=int, default=10000,
        help='Number of chains to generate (default: 10000)'
    )
    parser.add_argument(
        '--output', default='rainbow.tbl',
        help='Output table file (default: rainbow.tbl)'
    )

    args = parser.parse_args()

    print("[*] Generating rainbow table with parameters:")
    print(f"    Algorithm     : {args.algo}")
    print(f"    Charset       : {args.charset}")
    print(f"    Plain length  : {args.length}")
    print(f"    Chain length  : {args.chain_length}")
    print(f"    Chain count   : {args.chain_count}")
    print(f"    Output file   : {args.output}")

    generate_rainbow_table(
        algo=args.algo,
        charset=args.charset,
        pwd_len=args.length,
        chain_length=args.chain_length,
        chain_count=args.chain_count,
        outfile=args.output,
    )


if __name__ == '__main__':
    main()
