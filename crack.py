import argparse
import hmac
import math
import string
from itertools import product
from pathlib import Path

from ike import prepare_data, calculate_hash


ALPHABETS = {
    "a": string.ascii_letters + string.digits,
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
}


def read_task(path):
    text = Path(path).read_text(encoding="utf-8-sig").strip()

    if "*" in text:
        values = text.split("*")
    else:
        # Читаем исходный файлик с контрольными данными
        data = {}
        for line in text.splitlines():
            if line.strip():
                key, value = line.split(":", 1)
                data[key.strip()] = value.strip()

        keys = ("Ni", "Nr", "g_x", "g_y", "Ci", "Cr", "SAi", "IDr", "HASH")
        values = [data[key] for key in keys]

    if len(values) != 9:
        raise ValueError("Expected 9 fields")

    fields = [bytes.fromhex(value) for value in values]
    if not all(fields):
        raise ValueError("Empty field")

    target = fields[-1]

    if len(target) == 16:
        algorithm = "md5"
    elif len(target) == 20:
        algorithm = "sha1"
    else:
        raise ValueError("Invalid hash length")

    nonce, message = prepare_data(fields[:-1])
    return nonce, message, target, algorithm


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-m", "--mask", required=True)
    parser.add_argument("file")
    args = parser.parse_args()

    if not args.mask or any(char not in ALPHABETS for char in args.mask):
        parser.error("Invalid mask. Use a, d, l, u")

    try:
        nonce, message, target, algorithm = read_task(args.file)
    except (OSError, ValueError, KeyError) as error:
        parser.error(f"Invalid file: {error}")

    alphabets = [ALPHABETS[char] for char in args.mask]
    total = math.prod(len(alphabet) for alphabet in alphabets)

    print("Algorithm:", algorithm)
    print("Total:", total)
    print(f"Checked: 0/{total}")

    for checked, chars in enumerate(product(*alphabets), start=1):
        password = "".join(chars)
        result = calculate_hash(password, nonce, message, algorithm)

        if hmac.compare_digest(result, target):
            print(f"Checked: {checked}/{total}")
            print("Password found:", password)
            return

        if checked % 10000 == 0 and checked < total:
            print(f"Checked: {checked}/{total}", flush=True)

    print(f"Checked: {total}/{total}")
    print("Password not found")


if __name__ == "__main__":
    main()
