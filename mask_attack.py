"""
Mask syntax:
  L -> lowercase letter [a-z]
  U -> uppercase letter [A-Z]
  D -> digit [0-9]
  S -> special symbol
  C -> any alphabetic character [a-zA-Z]

Modes:
  --strict (default):
      Positions are fixed by the mask.
      Example: LLD -> [L][L][D] -> aa1, aa2, ... ab1, ...

  --random:
      Use all permutations of the character-type sequence described by the mask.
      Example: LLD -> patterns LLD, LDL, DLL
      So you get aa1, aa2, ..., a1b, 1ba, 1ab, b1a, ba1, ...
"""

import argparse
import hashlib
import itertools
import time
from tools.utilities.readFiles import parse_hashline

SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512')

LOWER = 'abcdefghijklmnopqrstuvwxyz'
UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
DIGITS = '0123456789'
SPECIAL = '!@#$%^&*()-_=+[{]}\\|;:\'",<.>/?`~'


def hash_with_algo(algo: str, data: bytes) -> str:
    if algo not in SUPPORTED:
        raise ValueError("Unsupported algorithm: " + algo)
    h = getattr(hashlib, algo)()
    h.update(data)
    return h.hexdigest()


def choose_algorithm():
    print("Choose hash algorithm:")
    for i, name in enumerate(SUPPORTED, start=1):
        print(f"  {i}) {name}")
    while True:
        sel = input("Enter choice (1-4): ").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(SUPPORTED):
            return SUPPORTED[int(sel) - 1]
        print("Invalid choice, try again.")


def type_to_charset(t: str) -> str:
    if t == 'L':
        return LOWER
    if t == 'U':
        return UPPER
    if t == 'D':
        return DIGITS
    if t == 'S':
        return SPECIAL
    if t == 'C':  # added C support
        return LOWER + UPPER
    raise ValueError(f"Unknown mask symbol: {t!r}")


def parse_mask(mask: str):
    types = []
    for ch in mask:
        if ch not in ('L', 'U', 'D', 'S', 'C'):
            raise ValueError(f"Invalid character in mask: {ch!r}. Allowed: L,U,D,S,C")
        types.append(ch)
    return types


def generate_strict_candidates(types):
    charsets = [type_to_charset(t) for t in types]
    for tup in itertools.product(*charsets):
        yield ''.join(tup)


def generate_perm_candidates(types):
    unique_patterns = set(itertools.permutations(types, len(types)))
    for pattern in sorted(unique_patterns):
        charsets = [type_to_charset(t) for t in pattern]
        for tup in itertools.product(*charsets):
            yield ''.join(tup)


def mask_attack(mask: str, algo: str, targets, salt_mode: bool, use_random: bool):
    types = parse_mask(mask)
    found = []
    total_tried = 0
    start = time.time()

    if use_random:
        candidate_iter = generate_perm_candidates(types)
    else:
        candidate_iter = generate_strict_candidates(types)

    for cand in candidate_iter:
        total_tried += 1

        for salt, target_hash in list(targets):
            data = (salt + cand).encode() if salt_mode and salt else cand.encode()
            if hash_with_algo(algo, data) == target_hash:
                print(f"[FOUND] hash={target_hash} salt='{salt}' password='{cand}'")
                found.append((target_hash, salt, cand))
                targets.remove((salt, target_hash))

        if not targets:
            elapsed = time.time() - start
            print(f"\nAll targets cracked in {elapsed:.2f}s after {total_tried} guesses.")
            return found, total_tried, elapsed

        if total_tried % 100000 == 0:
            elapsed = time.time() - start
            print(f"[progress] tried {total_tried:,} candidates, "
                  f"elapsed {elapsed:.1f}s, targets left: {len(targets)}")

    elapsed = time.time() - start
    print(f"\nFinished mask attack. Tried {total_tried:,} candidates in {elapsed:.2f}s. "
          f"Targets remaining: {len(targets)}")
    return found, total_tried, elapsed


def run_mask_attack(hashfile: str,
                    mask: str,
                    salt_mode: bool = False,
                    use_random: bool = False):

    algo = choose_algorithm()
    print(f"Selected algorithm: {algo}")

    targets = []
    cracked = []

    try:
        with open(hashfile, 'r', encoding='utf-8') as f:
            for line in f:
                salt, h = parse_hashline(line)
                if h:
                    targets.append((salt, h))
    except FileNotFoundError:
        print(f"[ERROR] Hash file not found: {hashfile}")
        return

    if not targets:
        print("No valid hashes found in file. Exiting.")
        return

    print(f"Mask: {mask} (types: {''.join(parse_mask(mask))})")
    mode_name = "permutation/random" if use_random else "strict"
    print(f"Mode: {mode_name}")
    print("Starting mask attack. Press Ctrl-C to stop.")

    try:
        found, tried, elapsed = mask_attack(mask, algo, targets, salt_mode, use_random)
    except ValueError as e:
        print(f"[ERROR] {e}")
        return

    print("\nSummary:")
    print(f"  Attempts: {tried:,}")
    print(f"  Time: {elapsed:.2f}s")
    if found:
        print("  Found:")
        for h, s, p in found:
            print(f"    {h}  (salt='{s}') -> {p}")
            cracked.append((h, s, p))
    else:
        print("  No passwords found using this mask.")

    print("\n\n---------Final Results---------")
    for h, s, p in cracked:
        print(f"    {h}  (salt='{s}') -> {p}")


def main():
    parser = argparse.ArgumentParser(description="mask-based hash cracker")
    parser.add_argument('--hashfile', required=True,
                        help='File with hashes (one per line). Use salt:hash if --salt-mode')
    parser.add_argument('--mask', required=True,
                        help="Mask string using L/U/D/S/C, e.g. LLD, UDS, CDD, etc.")
    parser.add_argument('--salt-mode', action='store_true',
                        help='Treat lines as salt:hash in the hash file')
    parser.add_argument('--random', action='store_true',
                        help='Use permutation/random mode instead of strict position mode')
    args = parser.parse_args()

    run_mask_attack(
        hashfile=args.hashfile,
        mask=args.mask,
        salt_mode=args.salt_mode,
        use_random=args.random,
    )


if __name__ == '__main__':
    main()
