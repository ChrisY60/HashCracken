def parse_hashline(line: str):
    line = line.strip()
    if not line:
        return None, None
    if ':' in line:
        salt, h = line.split(':', 1)
        return salt, h.strip().lower()
    return '', line.strip().lower()
