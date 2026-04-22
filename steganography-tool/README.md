# Steganography Tool

Hide secret messages inside images using LSB (Least Significant Bit) encoding.

## How It Works

Images store pixels as RGB values (0-255 for each color channel). The **least significant bit** of each value has minimal impact on the visible color - changing `254` to `255` is imperceptible to humans.

This tool replaces those LSBs with bits from your secret message. The result is an image that looks identical but contains hidden data.

```
Original pixel:  R=11111110  G=10101011  B=11001100
                         ^           ^           ^
                      (LSBs - we replace these with message bits)

With message:    R=11111111  G=10101010  B=11001101
                         ^           ^           ^
                      (Now contains: 1, 0, 1 from our message)
```

## Setup

```bash
pip install -r requirements.txt
```

## Usage

### Hide a message

```bash
python cli.py encode input.png "Your secret message here" output.png
```

### Reveal a message

```bash
python cli.py decode output.png
```

## Example

```bash
# Hide a message
python cli.py encode demo_images/sample.png "The treasure is buried under the old oak tree" secret.png

# The images look identical!
# But decode reveals the secret:
python cli.py decode secret.png
# Output: "The treasure is buried under the old oak tree"
```

## Limitations

- Works best with PNG images (lossless compression)
- JPEG compression will destroy the hidden message
- Message length is limited by image size (approximately `width * height * 3 / 8` characters)
