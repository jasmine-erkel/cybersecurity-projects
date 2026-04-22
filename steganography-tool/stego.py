"""
Steganography Tool - Hide secret messages in images using LSB encoding.

LSB (Least Significant Bit) encoding works by replacing the last bit of each
color channel (R, G, B) with bits from our secret message. Since changing the
last bit only alters the color value by 1 (out of 255), the change is invisible
to the human eye.
"""

from PIL import Image


def _text_to_bits(text: str) -> str:
    """Convert text to a binary string."""
    # Add a null terminator so we know where the message ends
    text += '\x00'
    bits = ''.join(format(ord(char), '08b') for char in text)
    return bits


def _bits_to_text(bits: str) -> str:
    """Convert a binary string back to text."""
    chars = []
    for i in range(0, len(bits), 8):
        byte = bits[i:i+8]
        if len(byte) < 8:
            break
        char = chr(int(byte, 2))
        if char == '\x00':  # Null terminator - end of message
            break
        chars.append(char)
    return ''.join(chars)


def encode(image_path: str, message: str, output_path: str) -> None:
    """
    Hide a message inside an image using LSB encoding.

    Args:
        image_path: Path to the input image (PNG recommended)
        message: The secret message to hide
        output_path: Where to save the output image
    """
    img = Image.open(image_path)

    # Convert to RGB if necessary (e.g., if RGBA or grayscale)
    if img.mode != 'RGB':
        img = img.convert('RGB')

    pixels = list(img.getdata())
    width, height = img.size

    # Convert message to bits
    bits = _text_to_bits(message)

    # Check if the image is large enough
    max_bits = len(pixels) * 3  # 3 color channels per pixel
    if len(bits) > max_bits:
        raise ValueError(
            f"Message too long! Max {max_bits // 8} characters for this image."
        )

    # Encode the message into the image
    new_pixels = []
    bit_index = 0

    for pixel in pixels:
        r, g, b = pixel

        # Modify each color channel's LSB if we have bits left
        if bit_index < len(bits):
            r = (r & ~1) | int(bits[bit_index])
            bit_index += 1
        if bit_index < len(bits):
            g = (g & ~1) | int(bits[bit_index])
            bit_index += 1
        if bit_index < len(bits):
            b = (b & ~1) | int(bits[bit_index])
            bit_index += 1

        new_pixels.append((r, g, b))

    # Create the new image
    new_img = Image.new('RGB', (width, height))
    new_img.putdata(new_pixels)
    new_img.save(output_path, 'PNG')

    print(f"Message hidden successfully in '{output_path}'")
    print(f"Message length: {len(message)} characters ({len(bits)} bits)")


def decode(image_path: str) -> str:
    """
    Extract a hidden message from an image.

    Args:
        image_path: Path to the image containing the hidden message

    Returns:
        The decoded secret message
    """
    img = Image.open(image_path)

    if img.mode != 'RGB':
        img = img.convert('RGB')

    pixels = list(img.getdata())

    # Extract LSBs from all pixels
    bits = []
    for pixel in pixels:
        for channel in pixel:
            bits.append(str(channel & 1))

    # Convert bits back to text
    message = _bits_to_text(''.join(bits))

    return message


if __name__ == '__main__':
    # Quick test
    print("Steganography module loaded. Use cli.py for command-line interface.")
