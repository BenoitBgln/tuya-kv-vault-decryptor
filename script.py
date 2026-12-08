"""
python3 script.py tuya_user.db tuya_enckey.db
"""

import argparse
import struct

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

HEADER_SIZE = 0x1C
RECORD_SIZE = 0x38


def derive_key(raw_key: bytes) -> bytes:
    """
    Wn : 32 bits word
    [W0, W1, W2, W3] -> [W2, W3, W0, W1]
    """
    
    if len(raw_key) != 16:
        raise ValueError("Invalid key length")

    reordered = raw_key[8:16] + raw_key[0:8]
    return bytes(
        byte
        for i in range(0, 16, 2)
        for byte in (reordered[i + 1], reordered[i])
    )


def parse_records(data: bytes):
    if len(data) < HEADER_SIZE:
        raise ValueError("File too small")

    (
        crc32,
        version,
        wr_count,
        data_hd_size,
        magic,
        mag_rec_max,
        mag_rec_cnt,
    ) = struct.unpack_from("<7I", data, 0)

    print(f"Version : {version}")
    print(f"Magic   : 0x{magic:08X}")
    print(f"Records : {mag_rec_cnt}/{mag_rec_max}")
    print(f"Data HD : 0x{data_hd_size:X}")
    print()

    if mag_rec_cnt > mag_rec_max:
        raise ValueError("Invalid number of records")

    for index in range(mag_rec_cnt):
        offset = HEADER_SIZE + index * RECORD_SIZE

        if offset + RECORD_SIZE > len(data):
            raise ValueError("Truncated record table")

        valid = struct.unpack_from("<I", data, offset)[0]

        key = data[offset + 4:offset + 36]
        key = key.split(b"\x00", 1)[0].decode(
            "utf-8", errors="replace"
        )

        size = struct.unpack_from("<I", data, offset + 0x28)[0]
        start = struct.unpack_from("<I", data, offset + 0x2C)[0]
        datalen = struct.unpack_from("<H", data, offset + 0x30)[0]
        crc32 = struct.unpack_from("<I", data, offset + 0x34)[0]

        yield {
            "index": index,
            "valid": valid,
            "key": key,
            "size": size,
            "start": start,
            "datalen": datalen,
            "crc32": crc32,
        }


def decrypt_record(data: bytes, record: dict, aes_key: bytes) -> bytes:
    start = record["start"]
    datalen = record["datalen"]

    if start + datalen > len(data):
        raise ValueError("Out-of-file data")

    encrypted = data[start:start + datalen]

    if not encrypted or len(encrypted) % 16:
        raise ValueError("Invalid AES length")

    plaintext = AES.new(aes_key, AES.MODE_ECB).decrypt(encrypted)

    try:
        plaintext = unpad(plaintext, 16)
    except ValueError:
        pass

    return plaintext


def get_records(key: bytes, data: bytes) -> dict:
    aes_key = derive_key(key)
    records = list(parse_records(data))
    kv = {}

    for record in records:
        if record["valid"] != 1:
            continue
        try:
            plaintext = decrypt_record(data, record, aes_key)
            kv[record['key']] = plaintext
        except ValueError as exc:
            print("Error :", exc)
    return kv

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("db", help="Path to tuya_user.db")
    parser.add_argument("key", help="Path to tuya_enckey.db")
    parser.add_argument("--record", help="Record name to decrypt (ex: p2p_auth_info)")
    args = parser.parse_args()

    with open(args.db, "rb") as f:
        data = f.read()

    with open(args.key, "rb") as f:
        raw_key = f.read()

    records = get_records(raw_key, data)

    for record_key, record_data in records.items():
        if args.record and record_key != args.record:
            continue

        print(f"[+] {record_key}")
        try:
            chars = record_data.decode("utf-8")
            print("ASCII:")
            print(chars,  '\n')
        except UnicodeDecodeError:
            print("HEX:")
            print(record_data.hex(), '\n')


if __name__ == "__main__":
    main()
