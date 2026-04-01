#!/usr/bin/env python3
"""
Data Encryption Standard (DES) Implementation

This module implements the Data Encryption Standard (DES) algorithm
from scratch for educational purposes.

WARNING: DES is no longer considered secure for real-world use.
This implementation is for educational purposes only.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

import struct
from typing import List, Tuple, Optional


class DES:
    """
    Data Encryption Standard (DES) Implementation
    
    A symmetric-key block cipher with:
    - 64-bit block size
    - 56-bit effective key size (64 bits with parity)
    - 16 rounds of Feistel network
    
    Attributes:
        key (bytes): The 64-bit encryption key (8 bytes)
        round_keys (List[int]): 16 round keys (48 bits each)
    """
    
    # Initial Permutation (IP) table
    IP = [
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    ]
    
    # Final Permutation (IP^-1) table
    IP_INV = [
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    ]
    
    # Expansion (E) table - expands 32 bits to 48 bits
    E = [
        32, 1, 2, 3, 4, 5,
        4, 5, 6, 7, 8, 9,
        8, 9, 10, 11, 12, 13,
        12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,
        20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,
        28, 29, 30, 31, 32, 1
    ]
    
    # Permutation (P) table
    P = [
        16, 7, 20, 21,
        29, 12, 28, 17,
        1, 15, 23, 26,
        5, 18, 31, 10,
        2, 8, 24, 14,
        32, 27, 3, 9,
        19, 13, 30, 6,
        22, 11, 4, 25
    ]
    
    # Permuted Choice 1 (PC-1) table - 64 bits to 56 bits
    PC1 = [
        57, 49, 41, 33, 25, 17, 9,
        1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27,
        19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
        7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29,
        21, 13, 5, 28, 20, 12, 4
    ]
    
    # Permuted Choice 2 (PC-2) table - 56 bits to 48 bits
    PC2 = [
        14, 17, 11, 24, 1, 5,
        3, 28, 15, 6, 21, 10,
        23, 19, 12, 4, 26, 8,
        16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55,
        30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53,
        46, 42, 50, 36, 29, 32
    ]
    
    # Number of left shifts per round
    SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
    
    # S-boxes (Substitution boxes) - 8 boxes, each 4x16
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
    
    def __init__(self, key: bytes):
        """
        Initialize DES with a 64-bit key.
        
        Args:
            key: 64-bit key as bytes (8 bytes)
            
        Raises:
            ValueError: If key is not 8 bytes
        """
        if len(key) != 8:
            raise ValueError(f"DES key must be 8 bytes (64 bits), got {len(key)} bytes")
        
        self.key = key
        self.round_keys = self._generate_round_keys()
    
    def _generate_round_keys(self) -> List[int]:
        """
        Generate 16 round keys from the initial key.
        
        Returns:
            List of 16 round keys (48 bits each as integers)
        """
        # Convert key to 64-bit integer
        key_int = int.from_bytes(self.key, 'big')
        
        # Apply PC-1 permutation (64 bits -> 56 bits)
        key_56 = self._permute(key_int, self.PC1, 64)
        
        # Split into C0 and D0 (28 bits each)
        C = (key_56 >> 28) & 0xFFFFFFF  # 28 bits
        D = key_56 & 0xFFFFFFF          # 28 bits
        
        round_keys = []
        
        # Generate 16 round keys
        for round_num in range(16):
            # Perform left shifts
            shift = self.SHIFT_SCHEDULE[round_num]
            C = self._left_rotate_28(C, shift)
            D = self._left_rotate_28(D, shift)
            
            # Combine C and D (56 bits)
            CD = (C << 28) | D
            
            # Apply PC-2 permutation (56 bits -> 48 bits)
            round_key = self._permute(CD, self.PC2, 56)
            round_keys.append(round_key)
        
        return round_keys
    
    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt a 64-bit block of plaintext.
        
        Args:
            plaintext: 64-bit block as bytes (8 bytes)
            
        Returns:
            Encrypted 64-bit block as bytes
            
        Raises:
            ValueError: If plaintext is not 8 bytes
        """
        if len(plaintext) != 8:
            raise ValueError(f"DES block must be 8 bytes (64 bits), got {len(plaintext)} bytes")
        
        # Convert plaintext to 64-bit integer
        block = int.from_bytes(plaintext, 'big')
        
        # Apply Initial Permutation (IP)
        block = self._permute(block, self.IP, 64)
        
        # Split into left and right halves (32 bits each)
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        # 16 rounds of Feistel network
        for i in range(16):
            L, R = self._feistel_round(L, R, self.round_keys[i])
        
        # Swap left and right halves (final swap)
        block = (R << 32) | L
        
        # Apply Final Permutation (IP^-1)
        block = self._permute(block, self.IP_INV, 64)
        
        # Convert back to bytes
        return block.to_bytes(8, 'big')
    
    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt a 64-bit block of ciphertext.
        
        Args:
            ciphertext: 64-bit block as bytes (8 bytes)
            
        Returns:
            Decrypted 64-bit block as bytes
            
        Raises:
            ValueError: If ciphertext is not 8 bytes
        """
        if len(ciphertext) != 8:
            raise ValueError(f"DES block must be 8 bytes (64 bits), got {len(ciphertext)} bytes")
        
        # Convert ciphertext to 64-bit integer
        block = int.from_bytes(ciphertext, 'big')
        
        # Apply Initial Permutation (IP)
        block = self._permute(block, self.IP, 64)
        
        # Split into left and right halves (32 bits each)
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        # 16 rounds of Feistel network in reverse order
        for i in range(15, -1, -1):
            L, R = self._feistel_round(L, R, self.round_keys[i])
        
        # Swap left and right halves (final swap)
        block = (R << 32) | L
        
        # Apply Final Permutation (IP^-1)
        block = self._permute(block, self.IP_INV, 64)
        
        # Convert back to bytes
        return block.to_bytes(8, 'big')
    
    def _feistel_round(self, L: int, R: int, round_key: int) -> Tuple[int, int]:
        """
        Perform one round of the Feistel network.
        
        Args:
            L: Left half (32 bits)
            R: Right half (32 bits)
            round_key: Round key (48 bits)
            
        Returns:
            Tuple of (new_L, new_R)
        """
        # f(R, K) function
        f_result = self._f_function(R, round_key)
        
        # XOR with left half
        new_R = L ^ f_result
        
        # Right half becomes new left half
        new_L = R
        
        return new_L, new_R
    
    def _f_function(self, R: int, round_key: int) -> int:
        """
        The f-function used in each Feistel round.
        
        Args:
            R: Right half (32 bits)
            round_key: Round key (48 bits)
            
        Returns:
            32-bit result
        """
        # Expansion: 32 bits -> 48 bits
        expanded = self._permute(R, self.E, 32)
        
        # XOR with round key
        xor_result = expanded ^ round_key
        
        # S-box substitution: 48 bits -> 32 bits
        sbox_result = self._sbox_substitution(xor_result)
        
        # Permutation
        result = self._permute(sbox_result, self.P, 32)
        
        return result
    
    def _sbox_substitution(self, data: int) -> int:
        """
        Apply S-box substitution (8 S-boxes, 6 bits each -> 4 bits each).
        
        Args:
            data: 48-bit input
            
        Returns:
            32-bit output
        """
        result = 0
        
        # Process each 6-bit chunk
        for i in range(8):
            # Extract 6 bits
            chunk = (data >> (42 - i * 6)) & 0x3F
            
            # Get row and column indices
            row = ((chunk & 0x20) >> 4) | (chunk & 0x01)  # First and last bits
            col = (chunk >> 1) & 0x0F                     # Middle 4 bits
            
            # Get S-box value
            sbox_value = self.S_BOXES[i][row][col]
            
            # Combine results
            result = (result << 4) | sbox_value
        
        return result
    
    def _permute(self, data: int, table: List[int], input_bits: int) -> int:
        """
        Permute bits according to a permutation table.
        
        Args:
            data: Input data as integer
            table: Permutation table (1-indexed positions)
            input_bits: Number of bits in input
            
        Returns:
            Permuted data as integer
        """
        result = 0
        
        for pos in table:
            # Get the bit at position 'pos' (1-indexed)
            bit = (data >> (input_bits - pos)) & 0x01
            
            # Set the bit in the result
            result = (result << 1) | bit
        
        return result
    
    def _left_rotate_28(self, value: int, shift: int) -> int:
        """
        Left rotate a 28-bit value.
        
        Args:
            value: 28-bit value
            shift: Number of positions to rotate (1 or 2)
            
        Returns:
            Rotated 28-bit value
        """
        mask = 0xFFFFFFF  # 28-bit mask
        
        # Rotate left
        result = ((value << shift) | (value >> (28 - shift))) & mask
        
        return result
    
    def encrypt_block(self, data: bytes) -> bytes:
        """
        Encrypt data of any length (with padding).
        
        Args:
            data: Data to encrypt (any length)
            
        Returns:
            Encrypted data (padded to multiple of 8 bytes)
        """
        from des_utils import pad_data
        padded = pad_data(data)
        
        encrypted = b''
        for i in range(0, len(padded), 8):
            block = padded[i:i+8]
            encrypted += self.encrypt(block)
        
        return encrypted
    
    def decrypt_block(self, data: bytes) -> bytes:
        """
        Decrypt data of any length (with unpadding).
        
        Args:
            data: Data to decrypt (must be multiple of 8 bytes)
            
        Returns:
            Decrypted data (with padding removed)
            
        Raises:
            ValueError: If data length is not multiple of 8 bytes
        """
        if len(data) % 8 != 0:
            raise ValueError(f"Data length must be multiple of 8 bytes, got {len(data)} bytes")
        
        decrypted = b''
        for i in range(0, len(data), 8):
            block = data[i:i+8]
            decrypted += self.decrypt(block)
        
        from des_utils import unpad_data
        return unpad_data(decrypted)
    
    def get_round_keys_hex(self) -> List[str]:
        """
        Get round keys in hexadecimal format.
        
        Returns:
            List of 16 round keys as hex strings
        """
        return [f"{key:012x}" for key in self.round_keys]
    
    def get_round_keys_binary(self) -> List[str]:
        """
        Get round keys in binary format.
        
        Returns:
            List of 16 round keys as binary strings (48 bits each)
        """
        return [f"{key:048b}" for key in self.round_keys]


def encrypt_file(input_file: str, output_file: str, key: bytes) -> None:
    """
    Encrypt a file using DES.
    
    Args:
        input_file: Path to input file
        output_file: Path to output file
        key: 64-bit DES key (8 bytes)
    """
    des = DES(key)
    
    with open(input_file, 'rb') as f:
        data = f.read()
    
    encrypted = des.encrypt_block(data)
    
    with open(output_file, 'wb') as f:
        f.write(encrypted)


def decrypt_file(input_file: str, output_file: str, key: bytes) -> None:
    """
    Decrypt a file using DES.
    
    Args:
        input_file: Path to input file
        output_file: Path to output file
        key: 64-bit DES key (8 bytes)
    """
    des = DES(key)
    
    with open(input_file, 'rb') as f:
        encrypted = f.read()
    
    decrypted = des.decrypt_block(encrypted)
    
    with open(output_file, 'wb') as f:
        f.write(decrypted)


if __name__ == "__main__":
    # Example usage
    key = b'12345678'  # 8-byte key
    plaintext = b'ABCDEFGH'  # 8-byte block
    
    print("DES Implementation Example")
    print("=" * 50)
    
    des = DES(key)
    
    print(f"Key: {key.hex()}")
    print(f"Plaintext: {plaintext.hex()}")
    
    # Encrypt
    ciphertext = des.encrypt(plaintext)
    print(f"Ciphertext: {ciphertext.hex()}")
    
    # Decrypt
    decrypted = des.decrypt(ciphertext)
    print(f"Decrypted: {decrypted.hex()}")
    
    # Verify
    if plaintext == decrypted:
        print("✓ Encryption/Decryption successful!")
    else:
        print("✗ Encryption/Decryption failed!")
    
    # Show round keys
    print("\nRound Keys (hex):")
    for i, key_hex in enumerate(des.get_round_keys_hex()):
        print(f"  Round {i+1:2d}: {key_hex}")