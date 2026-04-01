#!/usr/bin/env python3
"""
DES Algorithm Tests

This module contains comprehensive tests for the DES implementation,
including unit tests, integration tests, and known answer tests.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

import unittest
import struct
from typing import List, Tuple
from des import DES
from des_utils import pad_data, unpad_data, bytes_to_bits, bits_to_bytes, hex_to_bits, bits_to_hex


class TestDES(unittest.TestCase):
    """Test cases for DES implementation."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_key = b'12345678'  # 8-byte key
        self.test_plaintext = b'ABCDEFGH'  # 8-byte block
        self.des = DES(self.test_key)
    
    def test_initialization(self):
        """Test DES initialization with valid and invalid keys."""
        # Valid key
        des = DES(b'12345678')
        self.assertIsInstance(des, DES)
        
        # Invalid key (wrong length)
        with self.assertRaises(ValueError):
            DES(b'short')
        
        with self.assertRaises(ValueError):
            DES(b'verylongkeythatexceeds8bytes')
    
    def test_encrypt_decrypt_single_block(self):
        """Test basic encryption and decryption of a single block."""
        # Encrypt
        ciphertext = self.des.encrypt(self.test_plaintext)
        
        # Should be different from plaintext
        self.assertNotEqual(ciphertext, self.test_plaintext)
        
        # Should be 8 bytes
        self.assertEqual(len(ciphertext), 8)
        
        # Decrypt
        decrypted = self.des.decrypt(ciphertext)
        
        # Should match original plaintext
        self.assertEqual(decrypted, self.test_plaintext)
    
    def test_encrypt_decrypt_multiple_blocks(self):
        """Test encryption and decryption of multiple blocks."""
        # Test with padding
        data = b'Hello, World! This is a test message.'
        encrypted = self.des.encrypt_block(data)
        decrypted = self.des.decrypt_block(encrypted)
        
        self.assertEqual(decrypted, data)
        
        # Test with exact block size
        data = b'12345678' * 2  # 16 bytes, exactly 2 blocks
        encrypted = self.des.encrypt_block(data)
        decrypted = self.des.decrypt_block(encrypted)
        
        self.assertEqual(decrypted, data)
    
    def test_round_key_generation(self):
        """Test that 16 round keys are generated correctly."""
        round_keys = self.des.round_keys
        
        # Should have 16 round keys
        self.assertEqual(len(round_keys), 16)
        
        # Each round key should be 48 bits (12 hex digits)
        for key in round_keys:
            self.assertLess(key, 1 << 48)  # Less than 2^48
            self.assertGreaterEqual(key, 0)
        
        # Round keys should be different from each other
        unique_keys = set(round_keys)
        self.assertEqual(len(unique_keys), 16)
    
    def test_known_answer_tests(self):
        """Test with known answer test vectors."""
        # Test vector 1: All zeros
        key = bytes(8)  # 8 zero bytes
        plaintext = bytes(8)  # 8 zero bytes
        expected_ciphertext = bytes.fromhex('8CA64DE9C1B123A7')
        
        des = DES(key)
        ciphertext = des.encrypt(plaintext)
        self.assertEqual(ciphertext, expected_ciphertext)
        
        # Test vector 2: All ones
        key = b'\xFF' * 8
        plaintext = b'\xFF' * 8
        expected_ciphertext = bytes.fromhex('7359B2163E4EDC58')
        
        des = DES(key)
        ciphertext = des.encrypt(plaintext)
        self.assertEqual(ciphertext, expected_ciphertext)
        
        # Test vector 3: NIST example
        key = bytes.fromhex('133457799BBCDFF1')
        plaintext = bytes.fromhex('0123456789ABCDEF')
        expected_ciphertext = bytes.fromhex('85E813540F0AB405')
        
        des = DES(key)
        ciphertext = des.encrypt(plaintext)
        self.assertEqual(ciphertext, expected_ciphertext)
    
    def test_different_keys(self):
        """Test that different keys produce different ciphertexts."""
        plaintext = b'ABCDEFGH'
        
        # Key 1
        key1 = b'12345678'
        des1 = DES(key1)
        ciphertext1 = des1.encrypt(plaintext)
        
        # Key 2 (slightly different, changed an active bit, not just parity)
        key2 = b'22345678'
        des2 = DES(key2)
        ciphertext2 = des2.encrypt(plaintext)
        
        # Should be different
        self.assertNotEqual(ciphertext1, ciphertext2)
        
        # Each should decrypt correctly with its own key
        self.assertEqual(des1.decrypt(ciphertext1), plaintext)
        self.assertEqual(des2.decrypt(ciphertext2), plaintext)
        
        # Should NOT decrypt correctly with wrong key
        self.assertNotEqual(des1.decrypt(ciphertext2), plaintext)
        self.assertNotEqual(des2.decrypt(ciphertext1), plaintext)
    
    def test_avalanche_effect(self):
        """Test that small changes in input cause large changes in output."""
        plaintext1 = b'ABCDEFGH'
        plaintext2 = b'ABCDEFGI'  # Changed last byte
        
        ciphertext1 = self.des.encrypt(plaintext1)
        ciphertext2 = self.des.encrypt(plaintext2)
        
        # Calculate Hamming distance (number of different bits)
        diff_bits = sum(bin(b1 ^ b2).count('1') 
                       for b1, b2 in zip(ciphertext1, ciphertext2))
        
        # With good avalanche effect, about half the bits should differ
        # For 64-bit block, expect around 32 bits different
        self.assertGreater(diff_bits, 20)  # At least 20 bits should differ
        self.assertLess(diff_bits, 44)     # But not all bits
    
    def test_encrypt_decrypt_consistency(self):
        """Test that encrypt(decrypt(x)) = x and decrypt(encrypt(x)) = x."""
        # Test with random data
        import random
        
        for _ in range(10):
            # Generate random 8-byte block
            random_block = bytes(random.getrandbits(8) for _ in range(8))
            
            # Test encrypt then decrypt
            ciphertext = self.des.encrypt(random_block)
            decrypted = self.des.decrypt(ciphertext)
            self.assertEqual(decrypted, random_block)
            
            # Test with ciphertext as input (should work both ways)
            decrypted_first = self.des.decrypt(random_block)
            encrypted_back = self.des.encrypt(decrypted_first)
            self.assertEqual(encrypted_back, random_block)
    
    def test_invalid_input_sizes(self):
        """Test that invalid input sizes raise appropriate errors."""
        # Invalid plaintext sizes for encrypt
        with self.assertRaises(ValueError):
            self.des.encrypt(b'short')
        
        with self.assertRaises(ValueError):
            self.des.encrypt(b'verylongplaintextthatexceeds8bytes')
        
        # Invalid ciphertext sizes for decrypt
        with self.assertRaises(ValueError):
            self.des.decrypt(b'short')
        
        with self.assertRaises(ValueError):
            self.des.decrypt(b'verylongciphertextthatexceeds8bytes')
        
        # Invalid data size for decrypt_block (not multiple of 8)
        with self.assertRaises(ValueError):
            self.des.decrypt_block(b'notmultipleof8')
    
    def test_round_keys_output(self):
        """Test round key output formats."""
        hex_keys = self.des.get_round_keys_hex()
        binary_keys = self.des.get_round_keys_binary()
        
        # Should have 16 keys
        self.assertEqual(len(hex_keys), 16)
        self.assertEqual(len(binary_keys), 16)
        
        # Hex keys should be 12 characters (48 bits = 12 hex digits)
        for key in hex_keys:
            self.assertEqual(len(key), 12)
            # Should be valid hex
            int(key, 16)  # Should not raise
        
        # Binary keys should be 48 characters
        for key in binary_keys:
            self.assertEqual(len(key), 48)
            # Should contain only 0 and 1
            self.assertTrue(all(c in '01' for c in key))
    
    def test_file_encryption_decryption(self):
        """Test file encryption and decryption functions."""
        import tempfile
        import os
        
        # Create temporary files
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f_input:
            input_file = f_input.name
            f_input.write(b'This is a test file for DES encryption.\n' * 10)
        
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f_enc:
            encrypted_file = f_enc.name
        
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f_dec:
            decrypted_file = f_dec.name
        
        try:
            # Encrypt file
            from des import encrypt_file
            encrypt_file(input_file, encrypted_file, self.test_key)
            
            # Verify encrypted file is different
            with open(input_file, 'rb') as f:
                original_data = f.read()
            
            with open(encrypted_file, 'rb') as f:
                encrypted_data = f.read()
            
            self.assertNotEqual(encrypted_data, original_data)
            
            # Decrypt file
            from des import decrypt_file
            decrypt_file(encrypted_file, decrypted_file, self.test_key)
            
            # Verify decrypted file matches original
            with open(decrypted_file, 'rb') as f:
                decrypted_data = f.read()
            
            self.assertEqual(decrypted_data, original_data)
            
        finally:
            # Clean up temporary files
            for f in [input_file, encrypted_file, decrypted_file]:
                if os.path.exists(f):
                    os.unlink(f)


class TestDESUtils(unittest.TestCase):
    """Test cases for DES utility functions."""
    
    def test_pad_unpad(self):
        """Test padding and unpadding functions."""
        # Test with various lengths
        test_cases = [
            b'',  # Empty
            b'a',  # 1 byte
            b'ab',  # 2 bytes
            b'abc',  # 3 bytes
            b'abcd',  # 4 bytes
            b'abcde',  # 5 bytes
            b'abcdef',  # 6 bytes
            b'abcdefg',  # 7 bytes
            b'abcdefgh',  # 8 bytes (exact block)
            b'abcdefghi',  # 9 bytes
        ]
        
        for data in test_cases:
            padded = pad_data(data)
            
            # Padded length should be multiple of 8
            self.assertEqual(len(padded) % 8, 0)
            
            # Should be at least as long as original
            self.assertGreaterEqual(len(padded), len(data))
            
            # Unpadding should recover original
            unpadded = unpad_data(padded)
            self.assertEqual(unpadded, data)
    
    def test_invalid_unpad(self):
        """Test that invalid padding raises errors."""
        # Invalid padding length (0)
        with self.assertRaises(ValueError):
            unpad_data(b'\x00')
        
        # Invalid padding length (greater than data length)
        with self.assertRaises(ValueError):
            unpad_data(b'abc\x05')
        
        # Incorrect padding bytes
        with self.assertRaises(ValueError):
            unpad_data(b'a\x04\x04\x03\x04')
    
    def test_bit_conversions(self):
        """Test byte-bit conversion functions."""
        test_cases = [
            b'',  # Empty
            b'\x00',  # Zero
            b'\xFF',  # All ones
            b'\x01\x02\x03',  # Various bytes
            b'Hello',  # Text
        ]
        
        for data in test_cases:
            bits = bytes_to_bits(data)
            
            # Length should be 8 * number of bytes
            self.assertEqual(len(bits), len(data) * 8)
            
            # Should contain only 0 and 1
            self.assertTrue(all(c in '01' for c in bits))
            
            # Convert back
            back_to_bytes = bits_to_bytes(bits)
            self.assertEqual(back_to_bytes, data)
    
    def test_invalid_bit_conversion(self):
        """Test that invalid bit strings raise errors."""
        # Not multiple of 8
        with self.assertRaises(ValueError):
            bits_to_bytes('010')
        
        # Contains invalid characters
        with self.assertRaises(ValueError):
            bits_to_bytes('01020101')  # Contains '2'
    
    def test_hex_bit_conversions(self):
        """Test hex-bit conversion functions."""
        test_cases = [
            ('', ''),  # Empty
            ('0', '0000'),  # Single hex digit
            ('F', '1111'),  # Single hex digit
            ('0F', '00001111'),  # Two hex digits
            ('0123456789ABCDEF', '0000000100100011010001010110011110001001101010111100110111101111'),
        ]
        
        for hex_str, expected_bits in test_cases:
            bits = hex_to_bits(hex_str)
            self.assertEqual(bits, expected_bits)
            
            hex_back = bits_to_hex(bits)
            # Handle leading zeros
            expected_hex = hex_str.upper().zfill(len(hex_str))
            self.assertEqual(hex_back, expected_hex)
    
    def test_bit_operations(self):
        """Test bit manipulation functions."""
        from des_utils import permute_bits, split_bits, xor_bits, left_rotate_bits
        
        # Test permutation
        bits = '01010101'
        table = [8, 7, 6, 5, 4, 3, 2, 1]  # Reverse
        permuted = permute_bits(bits, table)
        self.assertEqual(permuted, '10101010')
        
        # Test split
        left, right = split_bits('01010101', 4)
        self.assertEqual(left, '0101')
        self.assertEqual(right, '0101')
        
        # Test XOR
        result = xor_bits('0101', '0011')
        self.assertEqual(result, '0110')
        
        # Test XOR with different lengths should fail
        with self.assertRaises(ValueError):
            xor_bits('0101', '001')
        
        # Test rotation
        rotated = left_rotate_bits('0101', 1)
        self.assertEqual(rotated, '1010')
        
        rotated = left_rotate_bits('0101', 4)  # Full rotation
        self.assertEqual(rotated, '0101')
    
    def test_sbox_lookup(self):
        """Test S-box lookup function."""
        from des_utils import sbox_lookup
        
        # Test valid inputs
        result = sbox_lookup(0, '011011')
        self.assertEqual(len(result), 4)
        self.assertTrue(all(c in '01' for c in result))
        
        # Test invalid S-box number
        with self.assertRaises(ValueError):
            sbox_lookup(8, '011011')
        
        with self.assertRaises(ValueError):
            sbox_lookup(-1, '011011')
        
        # Test invalid input length
        with self.assertRaises(ValueError):
            sbox_lookup(0, '01101')  # 5 bits
        
        with self.assertRaises(ValueError):
            sbox_lookup(0, '0110111')  # 7 bits
    
    def test_key_utilities(self):
        """Test key-related utility functions."""
        from des_utils import generate_random_key, validate_key, fix_key_parity, string_to_des_key
        
        # Test random key generation
        key = generate_random_key()
        self.assertEqual(len(key), 8)
        
        # Test parity validation and fixing
        # Create a key with incorrect parity
        bad_key = b'\x00' * 8  # All zeros has even parity (incorrect)
        self.assertFalse(validate_key(bad_key))
        
        # Fix parity
        fixed_key = fix_key_parity(bad_key)
        self.assertTrue(validate_key(fixed_key))
        
        # Test string to key conversion
        text_key = string_to_des_key("password")
        self.assertEqual(len(text_key), 8)
        self.assertTrue(validate_key(text_key))
        
        # Test with shorter string
        short_key = string_to_des_key("abc")
        self.assertEqual(len(short_key), 8)
        
        # Test with longer string
        long_key = string_to_des_key("verylongpassword")
        self.assertEqual(len(long_key), 8)


class TestDESPerformance(unittest.TestCase):
    """Performance tests for DES implementation."""
    
    def test_encryption_speed(self):
        """Test encryption speed (not a strict test, just measurement)."""
        import time
        
        des = DES(b'12345678')
        data = b'X' * 1024  # 1KB of data
        
        # Time encryption
        start = time.time()
        encrypted = des.encrypt_block(data)
        end = time.time()
        
        encryption_time = end - start
        
        # Should complete in reasonable time
        # (This is not a strict assertion, just for information)
        print(f"\nEncryption time for 1KB: {encryption_time:.4f} seconds")
        print(f"Throughput: {len(data) / encryption_time / 1024:.2f} KB/s")
        
        # Time decryption
        start = time.time()
        decrypted = des.decrypt_block(encrypted)
        end = time.time()
        
        decryption_time = end - start
        
        print(f"Decryption time for 1KB: {decryption_time:.4f} seconds")
        print(f"Throughput: {len(data) / decryption_time / 1024:.2f} KB/s")
        
        # Verify correctness
        self.assertEqual(decrypted, data)
    
    def test_memory_usage(self):
        """Test memory usage (informational)."""
        import sys
        
        des = DES(b'12345678')
        
        # Get approximate size
        size = sys.getsizeof(des)
        
        print(f"\nDES instance size: {size} bytes")
        print(f"Round keys size: {sys.getsizeof(des.round_keys)} bytes")
        
        # Should be reasonable (not gigabytes)
        self.assertLess(size, 10000)  # Less than 10KB


def run_all_tests():
    """Run all tests and print summary."""
    print("Running DES Algorithm Tests")
    print("=" * 60)
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test classes
    suite.addTests(loader.loadTestsFromTestCase(TestDES))
    suite.addTests(loader.loadTestsFromTestCase(TestDESUtils))
    suite.addTests(loader.loadTestsFromTestCase(TestDESPerformance))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 60)
    print("Test Summary:")
    print(f"  Tests run: {result.testsRun}")
    print(f"  Failures: {len(result.failures)}")
    print(f"  Errors: {len(result.errors)}")
    
    if result.wasSuccessful():
        print("\nAll tests passed!")
    else:
        print("\nSome tests failed!")
        
        # Print failure details
        for test, traceback in result.failures + result.errors:
            print(f"\nFailed test: {test}")
            print(traceback)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    # Run tests
    success = run_all_tests()
    
    # Exit with appropriate code
    exit(0 if success else 1)