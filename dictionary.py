import argparse
import hashlib
import time
from tools.utilities.readFiles import parse_hashline

SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512')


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


def dictionary_attack(word_iterable, algo: str, targets, salt_mode: bool):
    found = []
    total_tried = 0
    start = time.time()

    for raw in word_iterable:
        cand = raw.strip()
        if not cand:
            continue  # skip empty lines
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
    print(f"\nFinished dictionary attack. Tried {total_tried:,} candidates in {elapsed:.2f}s. "
          f"Targets remaining: {len(targets)}")
    return found, total_tried, elapsed


def run_dictionary_attack(hashfile: str,
                          wordlist_file: str,
                          salt_mode: bool = False):

    algo = choose_algorithm()
    print(f"Selected algorithm: {algo}")

    # Load target hashes
    targets = []
    cracked = []
    wordlist_file = wordlist_file.strip().strip('"')
    hashfile = hashfile.strip().strip('"')
    salt_mode = str(salt_mode).lower().strip()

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

    # Open wordlist and stream through it
    try:
        with open(wordlist_file, 'r', encoding='utf-8', errors='ignore') as wf:
            print(f"Loaded wordlist: {wordlist_file}")
            print(f"Targets loaded: {len(targets)}")
            print("Starting dictionary attack. Press Ctrl-C to stop.")
            found, tried, elapsed = dictionary_attack(wf, algo, targets, salt_mode)
    except FileNotFoundError:
        print(f"[ERROR] Wordlist file not found: {wordlist_file}")
        return

    # Summary
    print("\nSummary:")
    print(f"  Attempts: {tried:,}")
    print(f"  Time: {elapsed:.2f}s")
    if found:
        print("  Found:")
        for h, s, p in found:
            print(f"    {h}  (salt='{s}') -> {p}")
            cracked.append((h, s, p))
    else:
        print("  No passwords found using this wordlist.")

    print("\n\n---------Final Results---------")
    for h, s, p in cracked:
        print(f"    {h}  (salt='{s}') -> {p}")


def main():
    parser = argparse.ArgumentParser(description="dictionary-based hash cracker")
    parser.add_argument('--hashfile', required=True,
                        help='File with hashes (one per line). Use salt:hash if --salt-mode')
    parser.add_argument('--wordlist', required=True,
                        help='Text file containing candidate passwords, one per line')
    parser.add_argument('--salt-mode', action='store_true',
                        help='Treat lines as salt:hash in the hash file')
    args = parser.parse_args()

    run_dictionary_attack(
        hashfile=args.hashfile,
        wordlist_file=args.wordlist,
        salt_mode=args.salt_mode,
    )


if __name__ == '__main__':
    main()
