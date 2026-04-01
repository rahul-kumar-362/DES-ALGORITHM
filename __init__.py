"""
DES (Data Encryption Standard) Implementation

A complete implementation of the Data Encryption Standard algorithm
for educational purposes.

WARNING: DES is no longer considered secure for real-world use.
This implementation is for educational purposes only.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

from .des import DES, encrypt_file, decrypt_file
from .des_utils import (
    pad_data, unpad_data, bytes_to_bits, bits_to_bytes,
    hex_to_bits, bits_to_hex, permute_bits, split_bits,
    xor_bits, left_rotate_bits, right_rotate_bits,
    sbox_lookup, generate_random_key, validate_key,
    fix_key_parity, string_to_des_key, print_bit_grid
)

__version__ = "1.0.0"
__author__ = "Claude Code Max HYPER BEAST MODE"
__description__ = "Educational DES Implementation"

__all__ = [
    # Main DES class
    'DES',
    
    # File operations
    'encrypt_file',
    'decrypt_file',
    
    # Utility functions
    'pad_data',
    'unpad_data',
    'bytes_to_bits',
    'bits_to_bytes',
    'hex_to_bits',
    'bits_to_hex',
    'permute_bits',
    'split_bits',
    'xor_bits',
    'left_rotate_bits',
    'right_rotate_bits',
    'sbox_lookup',
    'generate_random_key',
    'validate_key',
    'fix_key_parity',
    'string_to_des_key',
    'print_bit_grid',
]