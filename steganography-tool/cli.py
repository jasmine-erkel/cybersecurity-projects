#!/usr/bin/env python3
"""
Command-line interface for the Steganography Tool.

Usage:
    python cli.py encode <input_image> <message> <output_image>
    python cli.py decode <image>

Examples:
    python cli.py encode photo.png "Secret message!" secret_photo.png
    python cli.py decode secret_photo.png
"""

import argparse
import sys
from stego import encode, decode


def main():
    parser = argparse.ArgumentParser(
        description='Hide and reveal secret messages in images using steganography.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python cli.py encode input.png "My secret" output.png
  python cli.py decode output.png
        '''
    )

    subparsers = parser.add_subparsers(dest='command', help='Command to run')

    # Encode command
    encode_parser = subparsers.add_parser('encode', help='Hide a message in an image')
    encode_parser.add_argument('input', help='Input image path')
    encode_parser.add_argument('message', help='Secret message to hide')
    encode_parser.add_argument('output', help='Output image path')

    # Decode command
    decode_parser = subparsers.add_parser('decode', help='Extract hidden message from an image')
    decode_parser.add_argument('image', help='Image containing hidden message')

    args = parser.parse_args()

    if args.command == 'encode':
        try:
            encode(args.input, args.message, args.output)
        except FileNotFoundError:
            print(f"Error: Could not find image '{args.input}'")
            sys.exit(1)
        except ValueError as e:
            print(f"Error: {e}")
            sys.exit(1)

    elif args.command == 'decode':
        try:
            message = decode(args.image)
            print(f"\nHidden message: {message}")
        except FileNotFoundError:
            print(f"Error: Could not find image '{args.image}'")
            sys.exit(1)

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == '__main__':
    main()
