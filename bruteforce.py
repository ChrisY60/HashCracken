import argparse
import hashlib
import itertools
import time
from tools.utilities.readFiles import parse_hashline

SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512')
DEFAULT_CHARSET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'


def hash_with_algo(algo: str, data: bytes) -> str:
    if algo not in SUPPORTED:
        raise ValueError("Unsupported algorithm: " + algo)
    h = getattr(hashlib, algo)()
    h.update(data)
    return h.hexdigest()


def brute_force(charset, max_len, algo, targets, salt_mode):
    found = []
    total_tried = 0
    start = time.time()

    for length in range(1, max_len + 1):
        for tup in itertools.product(charset, repeat=length):
            cand = ''.join(tup)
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
                print(f"[progress] tried {total_tried:,} candidates, elapsed {elapsed:.1f}s, targets left: {len(targets)}")

    elapsed = time.time() - start
    print(f"\nFinished search. Tried {total_tried:,} candidates in {elapsed:.2f}s. Targets remaining: {len(targets)}")
    return found, total_tried, elapsed


def choose_algorithm():
    print("Choose hash algorithm:")
    for i, name in enumerate(SUPPORTED, start=1):
        print(f"  {i}) {name}")
    while True:
        sel = input("Enter choice (1-4): ").strip()
        if sel.isdigit() and 1 <= int(sel) <= len(SUPPORTED):
            return SUPPORTED[int(sel) - 1]
        print("Invalid choice, try again.")


def run_bruteforce(hashfile: str,
                   salt_mode: bool = False,
                   charset: str = DEFAULT_CHARSET,
                   max_len: int = 4):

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

    space = sum(len(charset) ** L for L in range(1, max_len + 1))
    print(f"Charset length: {len(charset)}. Candidate space up to length {max_len}: {space:,}")
    print("Starting brute-force. Press Ctrl-C to stop.")

    try:
        found, tried, elapsed = brute_force(charset, max_len, algo, targets, salt_mode)
        print("\nSummary:")
        print(f"  Attempts: {tried:,}")
        print(f"  Time: {elapsed:.2f}s")
        if found:
            print("  Found:")
            for h, s, p in found:
                print(f"    {h}  (salt='{s}') -> {p}")
                cracked.append((h, s, p))
        else:
            print("  No passwords found in searched space.")

        print("\n\n---------Final Results---------")
        for h, s, p in cracked:
            print(f"    {h}  (salt='{s}') -> {p}")

    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting current brute-force run.")


def main():
    parser = argparse.ArgumentParser(description="bruteforce hash cracker")
    parser.add_argument('--hashfile', required=True,
                        help='File with hashes (one per line). Use salt:hash if --salt-mode')
    parser.add_argument('--salt-mode', action='store_true',
                        help='treat lines as salt:hash')
    parser.add_argument('--charset', default=DEFAULT_CHARSET,
                        help='characters to use (default: lowercase+uppercase+digits)')
    parser.add_argument('--max-len', type=int, default=4,
                        help='maximum password length to brute-force (default: 4)')
    args = parser.parse_args()

    run_bruteforce(
        hashfile=args.hashfile,
        salt_mode=args.salt_mode,
        charset=args.charset,
        max_len=args.max_len,
    )


if __name__ == '__main__':
    main()
