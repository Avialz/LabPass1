import argparse
from ike import FIXED_HEX, prepare_data, calculate_hash


def main():
    parser = argparse.ArgumentParser(description="Generate an IKEv1 Aggressive test")
    parser.add_argument("-m", "--method", choices=("md5", "sha1"), required=True)
    parser.add_argument("-p", "--password", required=True)
    args = parser.parse_args()

    fields = [bytes.fromhex(value) for value in FIXED_HEX]
    nonce, message = prepare_data(fields)

    result = calculate_hash(args.password, nonce, message, args.method)

    # Ni*Nr*g_x*g_y*Ci*Cr*SAi*IDr*HASH
    print("*".join(FIXED_HEX + (result.hex(),)))


if __name__ == "__main__":
    main()
