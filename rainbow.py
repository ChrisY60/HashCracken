import argparse
import hashlib
import time
from dataclasses import dataclass
from tools.utilities.readFiles import parse_hashline

SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512')


@dataclass
class RainbowTableMeta:
    algo: str
    charset: str
    plain_len: int
    chain_len: int


def hash_with_algo(algo: str, data: bytes) -> str:
    algo = algo.lower()
    if algo not in SUPPORTED:
        raise ValueError(f"Unsupported algorithm in rainbow table: {algo}")
    h = getattr(hashlib, algo)()
    h.update(data)
    return h.hexdigest()


def reduction_func(hash_hex: str, step: int, charset: str, plain_len: int) -> str:
    """
    Reduction function: maps (hash, step) -> plaintext in charset of length plain_len.
    This MUST match the reduction used in the rainbow table generator.
    """
    # Interpret hash as big integer and mix in step
    base = len(charset)
    num = int(hash_hex, 16) + step
    chars = []
    for _ in range(plain_len):
        num, idx = divmod(num, base)
        chars.append(charset[idx])
    return ''.join(chars)


def load_rainbow_table(path: str):
    """
    Expected .tbl format:
      #algo=md5 charset=abc123 length=4 chain_len=1000
      start_plain1 end_plain1
      start_plain2 end_plain2
      ...

    Lines starting with '#' are comments/header.
    """
    meta = None
    end_to_start = {}

    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if line.startswith('#'):
                    # header / comment
                    # example header: "#algo=md5 charset=abc123 length=4 chain_len=1000"
                    header = line.lstrip('#').strip()
                    if not header:
                        continue
                    parts = header.split()
                    kv = {}
                    for part in parts:
                        if '=' in part:
                            k, v = part.split('=', 1)
                            kv[k.strip()] = v.strip()
                    if 'algo' in kv and 'charset' in kv and 'length' in kv and 'chain_len' in kv:
                        meta = RainbowTableMeta(
                            algo=kv['algo'],
                            charset=kv['charset'],
                            plain_len=int(kv['length']),
                            chain_len=int(kv['chain_len']),
                        )
                else:
                    # chain line: "start end"
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    start_plain, end_plain = parts[0], parts[1]
                    end_to_start[end_plain] = start_plain
    except FileNotFoundError:
        print(f"[ERROR] Rainbow table file not found: {path}")
        return None, None

    if meta is None:
        print("[ERROR] No valid header found in rainbow table (.tbl).")
        return None, None

    if not end_to_start:
        print("[ERROR] Rainbow table appears to be empty.")
        return None, None

    print(f"[+] Loaded rainbow table: {path}")
    print(f"    algo={meta.algo}, charset_len={len(meta.charset)}, "
          f"plain_len={meta.plain_len}, chain_len={meta.chain_len}, "
          f"chains={len(end_to_start)}")
    return meta, end_to_start


def recover_from_table(target_hash: str,
                       meta: RainbowTableMeta,
                       end_to_start: dict) -> str | None:
    """
    Try to recover the plaintext for target_hash using the rainbow table.
    Returns plaintext if found, else None.
    """
    algo = meta.algo
    charset = meta.charset
    plain_len = meta.plain_len
    chain_len = meta.chain_len

    # For each possible position in the chain, from end backwards
    for t in reversed(range(chain_len)):
        h = target_hash
        # Move forward from position t to end of chain, applying R and H
        for i in range(t, chain_len):
            plain = reduction_func(h, i, charset, plain_len)
            h = hash_with_algo(algo, plain.encode())
        # After this loop, 'plain' is candidate chain end
        candidate_end = plain
        if candidate_end in end_to_start:
            start_plain = end_to_start[candidate_end]
            # Regenerate full chain from start_plain and search for target_hash
            curr_plain = start_plain
            for i in range(chain_len):
                h = hash_with_algo(algo, curr_plain.encode())
                if h == target_hash:
                    return curr_plain
                curr_plain = reduction_func(h, i, charset, plain_len)
    return None


def run_rainbow_attack(hashfile: str, tablefile: str):
    """
    High-level runner: load .tbl, then try to recover each hash in hashfile.
    Only supports UNSALTED hashes (salt in hashfile will be ignored).
    """
    meta, end_to_start = load_rainbow_table(tablefile)
    if meta is None or end_to_start is None:
        return

    # Load target hashes (unsalted only)
    targets = []
    try:
        with open(hashfile, 'r', encoding='utf-8') as f:
            for line in f:
                salt, h = parse_hashline(line)
                if not h:
                    continue
                if salt:
                    print(f"[WARN] Salt '{salt}' ignored for rainbow attack (unsupported).")
                targets.append(h)
    except FileNotFoundError:
        print(f"[ERROR] Hash file not found: {hashfile}")
        return

    if not targets:
        print("No valid hashes found in file. Exiting.")
        return

    print(f"[+] Loaded {len(targets)} target hashes.")
    print("Starting rainbow-table lookup...")

    start_time = time.time()
    cracked = []

    for idx, h in enumerate(targets, start=1):
        print(f"\n[+] Target {idx}/{len(targets)}: {h}")
        t0 = time.time()
        pwd = recover_from_table(h, meta, end_to_start)
        dt = time.time() - t0
        if pwd is not None:
            print(f"    [FOUND] {h} -> {pwd} (time {dt:.3f}s)")
            cracked.append((h, pwd))
        else:
            print(f"    [MISS]  {h} not found in this rainbow table (time {dt:.3f}s)")

    total_time = time.time() - start_time
    print("\nSummary:")
    print(f"  Total time: {total_time:.2f}s")
    print(f"  Cracked: {len(cracked)}/{len(targets)}")

    if cracked:
        print("\n  Cracked pairs:")
        for h, p in cracked:
            print(f"    {h} -> {p}")


def main():
    parser = argparse.ArgumentParser(description="Rainbow-table hash cracker")
    parser.add_argument('--hashfile', required=True,
                        help='File with UNSALTED hashes (one per line)')
    parser.add_argument('--table', required=True,
                        help='.tbl rainbow table file')
    args = parser.parse_args()

    run_rainbow_attack(
        hashfile=args.hashfile,
        tablefile=args.table,
    )


if __name__ == '__main__':
    main()
