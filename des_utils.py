#!/usr/bin/env python3
"""
DES Utility Functions

This module provides utility functions for the DES implementation,
including padding, bit manipulation, and helper functions.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

import struct
from typing import List, Tuple, Optional, Union
import binascii


def pad_data(data: bytes, block_size: int = 8) -> bytes:
    """
    Pad data to be a multiple of block_size using PKCS#7 padding.
    
    Args:
        data: Data to pad
        block_size: Block size in bytes (default: 8 for DES)
        
    Returns:
        Padded data
        
    Example:
        >>> pad_data(b'hello', 8)
        b'hello\\x03\\x03\\x03'
    """
    padding_length = block_size - (len(data) % block_size)
    if padding_length == 0:
        padding_length = block_size
    
    padding = bytes([padding_length] * padding_length)
    return data + padding


def unpad_data(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding from data.
    
    Args:
        data: Padded data
        
    Returns:
        Data without padding
        
    Raises:
        ValueError: If padding is invalid
        
    Example:
        >>> unpad_data(b'hello\\x03\\x03\\x03')
        b'hello'
    """
    if not data:
        return b''
    
    padding_length = data[-1]
    
    # Validate padding
    if padding_length < 1 or padding_length > len(data):
        raise ValueError("Invalid padding")
    
    # Check that all padding bytes are correct
    for i in range(1, padding_length + 1):
        if data[-i] != padding_length:
            raise ValueError("Invalid padding")
    
    return data[:-padding_length]


def bytes_to_bits(data: bytes) -> str:
    """
    Convert bytes to binary string representation.
    
    Args:
        data: Bytes to convert
        
    Returns:
        Binary string (e.g., '01010101...')
        
    Example:
        >>> bytes_to_bits(b'\\x01')
        '00000001'
    """
    return ''.join(f'{byte:08b}' for byte in data)


def bits_to_bytes(bits: str) -> bytes:
    """
    Convert binary string to bytes.
    
    Args:
        bits: Binary string (must be multiple of 8)
        
    Returns:
        Bytes
        
    Raises:
        ValueError: If bits length is not multiple of 8
        
    Example:
        >>> bits_to_bytes('00000001')
        b'\\x01'
    """
    if len(bits) % 8 != 0:
        raise ValueError(f"Bits length must be multiple of 8, got {len(bits)}")
    
    result = bytearray()
    for i in range(0, len(bits), 8):
        byte_str = bits[i:i+8]
        result.append(int(byte_str, 2))
    
    return bytes(result)


def hex_to_bits(hex_str: str) -> str:
    """
    Convert hexadecimal string to binary string.
    
    Args:
        hex_str: Hexadecimal string
        
    Returns:
        Binary string
        
    Example:
        >>> hex_to_bits('0F')
        '00001111'
    """
    # Remove any spaces or 0x prefix
    hex_str = hex_str.replace(' ', '').replace('0x', '')
    
    if not hex_str:
        return ''
        
    # Convert to integer then to binary
    num_bits = len(hex_str) * 4
    value = int(hex_str, 16)
    return f'{value:0{num_bits}b}'


def bits_to_hex(bits: str) -> str:
    """
    Convert binary string to hexadecimal string.
    
    Args:
        bits: Binary string
        
    Returns:
        Hexadecimal string
        
    Example:
        >>> bits_to_hex('00001111')
        '0F'
    """
    if not bits:
        return ''
        
    # Pad to multiple of 4 if needed
    if len(bits) % 4 != 0:
        bits = bits.zfill(len(bits) + (4 - len(bits) % 4))
    
    # Convert to hex
    value = int(bits, 2)
    hex_str = f'{value:X}'
    
    # Pad to original length / 4
    expected_length = len(bits) // 4
    hex_str = hex_str.zfill(expected_length)
    
    return hex_str


def permute_bits(bits: str, table: List[int]) -> str:
    """
    Permute bits according to a permutation table.
    
    Args:
        bits: Input bits as string
        table: Permutation table (1-indexed positions)
        
    Returns:
        Permuted bits as string
        
    Example:
        >>> permute_bits('01010101', [8,7,6,5,4,3,2,1])
        '10101010'
    """
    result = []
    for pos in table:
        # Positions are 1-indexed in DES tables
        result.append(bits[pos - 1])
    
    return ''.join(result)


def split_bits(bits: str, split_point: int) -> Tuple[str, str]:
    """
    Split bits into two parts.
    
    Args:
        bits: Bits to split
        split_point: Position to split at (0-indexed)
        
    Returns:
        Tuple of (left_bits, right_bits)
        
    Example:
        >>> split_bits('01010101', 4)
        ('0101', '0101')
    """
    return bits[:split_point], bits[split_point:]


def xor_bits(bits1: str, bits2: str) -> str:
    """
    XOR two bit strings.
    
    Args:
        bits1: First bit string
        bits2: Second bit string
        
    Returns:
        XOR result as bit string
        
    Raises:
        ValueError: If bit strings have different lengths
        
    Example:
        >>> xor_bits('0101', '0011')
        '0110'
    """
    if len(bits1) != len(bits2):
        raise ValueError(f"Bit strings must have same length: {len(bits1)} != {len(bits2)}")
    
    result = []
    for b1, b2 in zip(bits1, bits2):
        result.append('1' if b1 != b2 else '0')
    
    return ''.join(result)


def left_rotate_bits(bits: str, n: int) -> str:
    """
    Left rotate a bit string.
    
    Args:
        bits: Bit string to rotate
        n: Number of positions to rotate
        
    Returns:
        Rotated bit string
        
    Example:
        >>> left_rotate_bits('0101', 1)
        '1010'
    """
    n = n % len(bits)
    return bits[n:] + bits[:n]


def right_rotate_bits(bits: str, n: int) -> str:
    """
    Right rotate a bit string.
    
    Args:
        bits: Bit string to rotate
        n: Number of positions to rotate
        
    Returns:
        Rotated bit string
        
    Example:
        >>> right_rotate_bits('0101', 1)
        '1010'
    """
    n = n % len(bits)
    return bits[-n:] + bits[:-n]


def sbox_lookup(sbox_num: int, input_bits: str) -> str:
    """
    Look up value in S-box.
    
    Args:
        sbox_num: S-box number (0-7)
        input_bits: 6-bit input
        
    Returns:
        4-bit output
        
    Raises:
        ValueError: If sbox_num is not 0-7 or input_bits is not 6 bits
        
    Example:
        >>> sbox_lookup(0, '011011')
        '0101'
    """
    if sbox_num < 0 or sbox_num > 7:
        raise ValueError(f"S-box number must be 0-7, got {sbox_num}")
    
    if len(input_bits) != 6:
        raise ValueError(f"Input must be 6 bits, got {len(input_bits)} bits")
    
    # S-boxes from DES implementation
    S_BOXES = [
        # S1
        [
            [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
            [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
            [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
            [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
        ],
        # S2
        [
            [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
            [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
            [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
            [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
        ],
        # S3
        [
            [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
            [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
            [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
            [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
        ],
        # S4
        [
            [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
            [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
            [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
            [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
        ],
        # S5
        [
            [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
            [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
            [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
            [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
        ],
        # S6
        [
            [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
            [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
            [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
            [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
        ],
        # S7
        [
            [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
            [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
            [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
            [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
        ],
        # S8
        [
            [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
            [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
            [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
            [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
        ]
    ]
    
    # Get row and column
    row = int(input_bits[0] + input_bits[5], 2)  # First and last bits
    col = int(input_bits[1:5], 2)                # Middle 4 bits
    
    # Look up value
    value = S_BOXES[sbox_num][row][col]
    
    # Convert to 4-bit binary
    return f'{value:04b}'


def visualize_des_round(round_num: int, L: str, R: str, round_key: str, 
                       expanded: str, xor_result: str, sbox_result: str,
                       f_result: str, new_L: str, new_R: str) -> None:
    """
    Visualize one round of DES for educational purposes.
    
    Args:
        round_num: Round number (1-16)
        L: Left half (32 bits)
        R: Right half (32 bits)
        round_key: Round key (48 bits)
        expanded: Expanded R (48 bits)
        xor_result: XOR of expanded and round key (48 bits)
        sbox_result: S-box output (32 bits)
        f_result: f-function result (32 bits)
        new_L: New left half (32 bits)
        new_R: New right half (32 bits)
    """
    print(f"\n{'='*60}")
    print(f"DES Round {round_num}")
    print(f"{'='*60}")
    
    print(f"L:  {L}")
    print(f"R:  {R}")
    print(f"K:  {round_key}")
    print()
    
    print("Expansion (E):")
    print(f"  R (32): {R}")
    print(f"  E(R) (48): {expanded}")
    print()
    
    print("XOR with Round Key:")
    print(f"  E(R): {expanded}")
    print(f"  K:    {round_key}")
    print(f"  XOR:  {xor_result}")
    print()
    
    print("S-box Substitution (8 S-boxes):")
    print(f"  Input (48): {xor_result}")
    print(f"  Output (32): {sbox_result}")
    print()
    
    print("Permutation (P):")
    print(f"  Input (32): {sbox_result}")
    print(f"  Output (32): {f_result}")
    print()
    
    print("XOR with Left Half:")
    print(f"  f(R,K): {f_result}")
    print(f"  L:      {L}")
    print(f"  new_R:  {new_R}")
    print()
    
    print("Swap:")
    print(f"  new_L = R: {new_L}")
    print(f"  new_R:     {new_R}")


def generate_random_key() -> bytes:
    """
    Generate a random 64-bit DES key.
    
    Returns:
        Random 64-bit key as bytes (8 bytes)
    """
    import os
    return os.urandom(8)


def validate_key(key: bytes) -> bool:
    """
    Validate a DES key (check parity bits).
    
    Args:
        key: 64-bit key to validate
        
    Returns:
        True if key has valid parity bits
        
    Note:
        DES keys have odd parity in each byte (LSB is parity bit)
    """
    if len(key) != 8:
        return False
    
    for byte in key:
        # Count bits (excluding parity bit)
        bit_count = bin(byte >> 1).count('1')
        
        # Parity bit should make total bits odd
        if (bit_count + (byte & 0x01)) % 2 == 0:
            return False
    
    return True


def fix_key_parity(key: bytes) -> bytes:
    """
    Fix parity bits in a DES key.
    
    Args:
        key: 64-bit key (may have incorrect parity)
        
    Returns:
        Key with correct parity bits
        
    Raises:
        ValueError: If key is not 8 bytes
    """
    if len(key) != 8:
        raise ValueError(f"Key must be 8 bytes, got {len(key)} bytes")
    
    fixed = bytearray()
    for byte in key:
        # Count bits (excluding LSB)
        bit_count = bin(byte >> 1).count('1')
        
        # Set parity bit to make total bits odd
        if (bit_count + (byte & 0x01)) % 2 == 0:
            # Flip parity bit
            fixed.append(byte ^ 0x01)
        else:
            fixed.append(byte)
    
    return bytes(fixed)


def string_to_des_key(text: str) -> bytes:
    """
    Convert a string to a valid DES key.
    
    Args:
        text: String (will be padded/truncated to 8 bytes)
        
    Returns:
        64-bit DES key with correct parity
    """
    # Convert to bytes
    key_bytes = text.encode('utf-8')
    
    # Pad or truncate to 8 bytes
    if len(key_bytes) < 8:
        # Pad with zeros
        key_bytes = key_bytes.ljust(8, b'\x00')
    elif len(key_bytes) > 8:
        # Truncate to 8 bytes
        key_bytes = key_bytes[:8]
    
    # Fix parity bits
    return fix_key_parity(key_bytes)


def print_bit_grid(bits: str, bits_per_row: int = 8, 
                   show_indices: bool = True, title: str = "") -> None:
    """
    Print bits in a grid format for visualization.
    
    Args:
        bits: Bit string to display
        bits_per_row: Number of bits per row
        show_indices: Whether to show bit indices
        title: Optional title
    """
    if title:
        print(f"\n{title}")
        print("-" * (bits_per_row * 2 + 10))
    
    for i in range(0, len(bits), bits_per_row):
        row_bits = bits[i:i+bits_per_row]
        
        if show_indices:
            indices = ' '.join(f'{i+j+1:2d}' for j in range(len(row_bits)))
            print(f"Bits {i+1:2d}-{i+len(row_bits):2d}: {indices}")
        
        # Print bits with spacing
        spaced_bits = ' '.join(row_bits)
        print(f"          {spaced_bits}")
        
        # Print byte boundaries
        if bits_per_row == 8:
            byte_num = i // 8 + 1
            print(f"          Byte {byte_num}")


if __name__ == "__main__":
    # Example usage of utility functions
    print("DES Utility Functions Demo")
    print("=" * 50)
    
    # Test padding
    data = b"Hello"
    padded = pad_data(data)
    unpadded = unpad_data(padded)
    
    print(f"Original: {data}")
    print(f"Padded:   {padded}")
    print(f"Unpadded: {unpadded}")
    print()
    
    # Test bit conversions
    test_bytes = b"\x01\x02"
    bits = bytes_to_bits(test_bytes)
    back_to_bytes = bits_to_bytes(bits)
    
    print(f"Bytes: {test_bytes.hex()}")
    print(f"Bits:  {bits}")
    print(f"Back:  {back_to_bytes.hex()}")
    print()
    
    # Test hex conversions
    hex_str = "0F1A"
    bits_from_hex = hex_to_bits(hex_str)
    hex_from_bits = bits_to_hex(bits_from_hex)
    
    print(f"Hex:   {hex_str}")
    print(f"Bits:  {bits_from_hex}")
    print(f"Back:  {hex_from_bits}")
    print()
    
    # Test S-box lookup
    sbox_input = "011011"  # 6 bits
    sbox_output = sbox_lookup(0, sbox_input)
    
    print(f"S-box 0 input:  {sbox_input}")
    print(f"S-box 0 output: {sbox_output}")
    print()
    
    # Test bit operations
    bits1 = "01010101"
    bits2 = "00110011"
    xor_result = xor_bits(bits1, bits2)
    
    print(f"Bits 1: {bits1}")
    print(f"Bits 2: {bits2}")
    print(f"XOR:    {xor_result}")
    print()
    
    # Test rotation
    rotated = left_rotate_bits("0101", 1)
    print(f"Original: 0101")
    print(f"Rotated:  {rotated}")