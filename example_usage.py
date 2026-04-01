#!/usr/bin/env python3
"""
DES Algorithm Example Usage

This module demonstrates various ways to use the DES implementation
with practical examples and use cases.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

import os
import sys
from typing import Optional
from des import DES, encrypt_file, decrypt_file
from des_utils import (
    pad_data, unpad_data, bytes_to_bits, bits_to_bytes,
    hex_to_bits, bits_to_hex, generate_random_key,
    validate_key, fix_key_parity, string_to_des_key,
    print_bit_grid
)


def example_basic_encryption():
    """Example 1: Basic encryption and decryption."""
    print("=" * 60)
    print("Example 1: Basic Encryption/Decryption")
    print("=" * 60)
    
    # Create a DES instance with a key
    key = b'mysecret'  # 8-byte key
    des = DES(key)
    
    # Plaintext to encrypt (must be 8 bytes for single block)
    plaintext = b'ABCDEFGH'  # 8-byte block
    
    print(f"Key:        {key.hex()}")
    print(f"Plaintext:  {plaintext.hex()} ({plaintext})")
    
    # Encrypt
    ciphertext = des.encrypt(plaintext)
    print(f"Ciphertext: {ciphertext.hex()}")
    
    # Decrypt
    decrypted = des.decrypt(ciphertext)
    print(f"Decrypted:  {decrypted.hex()} ({decrypted})")
    
    # Verify
    if plaintext == decrypted:
        print("✅ Encryption/Decryption successful!")
    else:
        print("❌ Encryption/Decryption failed!")
    
    print()


def example_text_encryption():
    """Example 2: Encrypting text messages of any length."""
    print("=" * 60)
    print("Example 2: Text Message Encryption")
    print("=" * 60)
    
    # Create DES instance
    key = b'password'
    des = DES(key)
    
    # Message to encrypt
    message = "Hello, DES World! This is a secret message."
    print(f"Original message: {message}")
    
    # Convert to bytes and encrypt
    message_bytes = message.encode('utf-8')
    encrypted = des.encrypt_block(message_bytes)
    
    print(f"Encrypted (hex): {encrypted.hex()[:64]}...")
    
    # Decrypt
    decrypted_bytes = des.decrypt_block(encrypted)
    decrypted_message = decrypted_bytes.decode('utf-8')
    
    print(f"Decrypted message: {decrypted_message}")
    
    # Verify
    if message == decrypted_message:
        print("✅ Text encryption successful!")
    else:
        print("❌ Text encryption failed!")
    
    print()


def example_file_encryption():
    """Example 3: Encrypting and decrypting files."""
    print("=" * 60)
    print("Example 3: File Encryption")
    print("=" * 60)
    
    # Create a test file
    test_filename = "test_des_file.txt"
    encrypted_filename = "test_des_file.enc"
    decrypted_filename = "test_des_file.dec"
    
    # Write test data
    with open(test_filename, 'w') as f:
        f.write("This is a test file for DES encryption.\n")
        f.write("It contains multiple lines of text.\n")
        f.write("DES will encrypt this file securely.\n")
    
    print(f"Created test file: {test_filename}")
    
    # Key for encryption
    key = b'filekey!!'
    
    try:
        # Encrypt the file
        encrypt_file(test_filename, encrypted_filename, key)
        print(f"Encrypted file: {encrypted_filename}")
        
        # Get file sizes
        original_size = os.path.getsize(test_filename)
        encrypted_size = os.path.getsize(encrypted_filename)
        
        print(f"Original size: {original_size} bytes")
        print(f"Encrypted size: {encrypted_size} bytes")
        
        # Decrypt the file
        decrypt_file(encrypted_filename, decrypted_filename, key)
        print(f"Decrypted file: {decrypted_filename}")
        
        # Verify contents
        with open(test_filename, 'r') as f1, open(decrypted_filename, 'r') as f2:
            original_content = f1.read()
            decrypted_content = f2.read()
        
        if original_content == decrypted_content:
            print("✅ File encryption successful!")
        else:
            print("❌ File encryption failed!")
        
    finally:
        # Clean up temporary files
        for filename in [test_filename, encrypted_filename, decrypted_filename]:
            if os.path.exists(filename):
                os.remove(filename)
                print(f"Cleaned up: {filename}")
    
    print()


def example_bit_manipulation():
    """Example 4: Bit-level operations and visualization."""
    print("=" * 60)
    print("Example 4: Bit Manipulation")
    print("=" * 60)
    
    # Create a simple example
    data = b'\x01\x23\x45\x67\x89\xAB\xCD\xEF'  # 8 bytes
    
    print("Original data (hex):", data.hex())
    print()
    
    # Convert to bits
    bits = bytes_to_bits(data)
    print("Data in binary (first 64 bits shown):")
    print_bit_grid(bits, bits_per_row=8, title="64-bit Block")
    print()
    
    # Show byte boundaries
    print("Byte boundaries:")
    for i in range(0, len(data)):
        byte_bits = bits[i*8:(i+1)*8]
        print(f"  Byte {i+1}: {data[i]:02X} = {byte_bits}")
    print()
    
    # Demonstrate permutation (simplified)
    from des_utils import permute_bits
    
    # Simple reverse permutation
    reverse_table = list(range(64, 0, -1))  # 64, 63, ..., 1
    permuted = permute_bits(bits, reverse_table)
    
    print("After reverse permutation:")
    print_bit_grid(permuted, bits_per_row=8, title="Permuted Block")
    print()
    
    # Convert back to bytes
    permuted_bytes = bits_to_bytes(permuted)
    print(f"Permuted data (hex): {permuted_bytes.hex()}")
    print()


def example_key_management():
    """Example 5: Key generation and management."""
    print("=" * 60)
    print("Example 5: Key Management")
    print("=" * 60)
    
    # 1. Generate random key
    print("1. Random Key Generation:")
    random_key = generate_random_key()
    print(f"   Random key: {random_key.hex()}")
    print(f"   Valid parity: {validate_key(random_key)}")
    print()
    
    # 2. Convert string to key
    print("2. String to Key Conversion:")
    password = "MySecretPassword123"
    string_key = string_to_des_key(password)
    print(f"   Password: {password}")
    print(f"   DES key: {string_key.hex()}")
    print(f"   Valid parity: {validate_key(string_key)}")
    print()
    
    # 3. Fix parity bits
    print("3. Parity Bit Fixing:")
    # Create a key with bad parity (all zeros has even parity)
    bad_key = b'\x00\x00\x00\x00\x00\x00\x00\x00'
    print(f"   Bad key: {bad_key.hex()}")
    print(f"   Valid parity: {validate_key(bad_key)}")
    
    fixed_key = fix_key_parity(bad_key)
    print(f"   Fixed key: {fixed_key.hex()}")
    print(f"   Valid parity: {validate_key(fixed_key)}")
    print()
    
    # 4. Show round keys
    print("4. Round Key Generation:")
    des = DES(string_key)
    round_keys = des.get_round_keys_hex()
    
    print("   First 4 round keys:")
    for i in range(4):
        print(f"     Round {i+1}: {round_keys[i]}")
    
    print("   Last 4 round keys:")
    for i in range(12, 16):
        print(f"     Round {i+1}: {round_keys[i]}")
    print()


def example_des_steps():
    """Example 6: Step-by-step DES demonstration."""
    print("=" * 60)
    print("Example 6: DES Step-by-Step")
    print("=" * 60)
    
    # Use a simple example
    key = b'\x01' * 8  # Simple key
    plaintext = b'\x00' * 8  # All zeros
    
    des = DES(key)
    
    print("DES Algorithm Steps:")
    print("1. Key Schedule Generation")
    print(f"   - Master key: {key.hex()}")
    print(f"   - Generated {len(des.round_keys)} round keys")
    print()
    
    print("2. Initial Permutation (IP)")
    print(f"   - Plaintext: {plaintext.hex()}")
    
    # Manually show IP (simplified)
    plaintext_bits = bytes_to_bits(plaintext)
    from des import DES as DESClass
    
    # Calculate IP manually for demonstration
    ip_result = 0
    for i, pos in enumerate(DESClass.IP):
        bit = (int.from_bytes(plaintext, 'big') >> (64 - pos)) & 0x01
        ip_result = (ip_result << 1) | bit
    
    ip_bytes = ip_result.to_bytes(8, 'big')
    print(f"   - After IP: {ip_bytes.hex()}")
    print()
    
    print("3. 16 Rounds of Feistel Network")
    print("   Each round performs:")
    print("   a. Expansion (32 bits → 48 bits)")
    print("   b. XOR with round key")
    print("   c. S-box substitution (8 S-boxes)")
    print("   d. Permutation")
    print("   e. XOR with left half")
    print("   f. Swap halves")
    print()
    
    print("4. Final Permutation (IP⁻¹)")
    ciphertext = des.encrypt(plaintext)
    print(f"   - Ciphertext: {ciphertext.hex()}")
    print()
    
    print("5. Decryption (reverse process)")
    decrypted = des.decrypt(ciphertext)
    print(f"   - Decrypted: {decrypted.hex()}")
    
    if plaintext == decrypted:
        print("✅ DES algorithm working correctly!")
    else:
        print("❌ DES algorithm failed!")
    
    print()


def example_error_handling():
    """Example 7: Error handling and edge cases."""
    print("=" * 60)
    print("Example 7: Error Handling")
    print("=" * 60)
    
    print("1. Invalid key length:")
    try:
        des = DES(b'short')
        print("   ❌ Should have raised ValueError")
    except ValueError as e:
        print(f"   ✅ Correctly raised: {e}")
    print()
    
    print("2. Invalid block size for encrypt:")
    des = DES(b'12345678')
    try:
        des.encrypt(b'short')
        print("   ❌ Should have raised ValueError")
    except ValueError as e:
        print(f"   ✅ Correctly raised: {e}")
    print()
    
    print("3. Invalid block size for decrypt:")
    try:
        des.decrypt(b'verylongblockthatexceeds8bytes')
        print("   ❌ Should have raised ValueError")
    except ValueError as e:
        print(f"   ✅ Correctly raised: {e}")
    print()
    
    print("4. Invalid data for decrypt_block (not multiple of 8):")
    try:
        des.decrypt_block(b'notmultipleof8')
        print("   ❌ Should have raised ValueError")
    except ValueError as e:
        print(f"   ✅ Correctly raised: {e}")
    print()
    
    print("5. Invalid padding:")
    from des_utils import unpad_data
    try:
        unpad_data(b'invalid\x00padding')
        print("   ❌ Should have raised ValueError")
    except ValueError as e:
        print(f"   ✅ Correctly raised: {e}")
    print()


def example_performance():
    """Example 8: Performance demonstration."""
    print("=" * 60)
    print("Example 8: Performance")
    print("=" * 60)
    
    import time
    
    des = DES(b'12345678')
    
    # Test different data sizes
    sizes = [64, 256, 1024, 4096, 16384]  # bytes
    
    print("Encryption Performance:")
    print(f"{'Size (bytes)':>12} {'Time (ms)':>12} {'Throughput (KB/s)':>18}")
    print("-" * 50)
    
    for size in sizes:
        data = os.urandom(size)  # Random data
        
        # Time encryption
        start = time.perf_counter()
        encrypted = des.encrypt_block(data)
        end = time.perf_counter()
        
        encryption_time = (end - start) * 1000  # ms
        throughput = size / (encryption_time / 1000) / 1024  # KB/s
        
        print(f"{size:12} {encryption_time:12.2f} {throughput:18.2f}")
    
    print()
    
    # Memory usage
    import sys
    print("Memory Usage:")
    print(f"  DES instance: {sys.getsizeof(des)} bytes")
    print(f"  Round keys: {sys.getsizeof(des.round_keys)} bytes")
    
    # Estimate for 1MB of data
    data_1mb = b'X' * 1024 * 1024
    start = time.perf_counter()
    _ = des.encrypt_block(data_1mb)
    end = time.perf_counter()
    
    time_1mb = end - start
    print(f"\n1MB encryption time: {time_1mb:.2f} seconds")
    print(f"Throughput: {1 / time_1mb:.2f} MB/s")
    print()


def interactive_demo():
    """Interactive DES demonstration."""
    print("=" * 60)
    print("Interactive DES Demo")
    print("=" * 60)
    
    while True:
        print("\nOptions:")
        print("  1. Encrypt a message")
        print("  2. Decrypt a message")
        print("  3. Generate random key")
        print("  4. Show DES steps")
        print("  5. Exit")
        
        choice = input("\nEnter choice (1-5): ").strip()
        
        if choice == '1':
            # Encrypt message
            message = input("Enter message to encrypt: ").strip()
            key_input = input("Enter key (8 characters or leave blank for random): ").strip()
            
            if len(key_input) == 0:
                key = generate_random_key()
                print(f"Generated key: {key.hex()}")
            else:
                key = string_to_des_key(key_input)
            
            des = DES(key)
            encrypted = des.encrypt_block(message.encode('utf-8'))
            
            print(f"\nEncrypted (hex): {encrypted.hex()}")
            print(f"Encrypted (base64): {encrypted.hex()}")
            
        elif choice == '2':
            # Decrypt message
            ciphertext_hex = input("Enter ciphertext (hex): ").strip()
            key_input = input("Enter key (8 characters): ").strip()
            
            try:
                ciphertext = bytes.fromhex(ciphertext_hex)
                key = string_to_des_key(key_input)
                
                des = DES(key)
                decrypted = des.decrypt_block(ciphertext)
                
                print(f"\nDecrypted: {decrypted.decode('utf-8')}")
                
            except Exception as e:
                print(f"Error: {e}")
        
        elif choice == '3':
            # Generate random key
            key = generate_random_key()
            print(f"\nRandom key: {key.hex()}")
            print(f"With parity: {validate_key(key)}")
            
            # Show as string if printable
            try:
                print(f"As string: {key.decode('ascii', errors='replace')}")
            except:
                pass
        
        elif choice == '4':
            # Show DES steps
            example_des_steps()
        
        elif choice == '5':
            print("Goodbye!")
            break
        
        else:
            print("Invalid choice. Please try again.")


def main():
    """Run all examples or specific ones based on command line."""
    examples = {
        '1': example_basic_encryption,
        '2': example_text_encryption,
        '3': example_file_encryption,
        '4': example_bit_manipulation,
        '5': example_key_management,
        '6': example_des_steps,
        '7': example_error_handling,
        '8': example_performance,
        '9': interactive_demo,
        'all': None
    }
    
    if len(sys.argv) > 1:
        # Run specific example
        example_num = sys.argv[1]
        if example_num in examples:
            if example_num == 'all':
                for func in examples.values():
                    if func is not None:
                        func()
            else:
                examples[example_num]()
        else:
            print(f"Unknown example: {example_num}")
            print("Available examples: 1-9, all")
    else:
        # Show menu
        print("DES Algorithm Examples")
        print("=" * 60)
        print("\nAvailable examples:")
        print("  1. Basic encryption/decryption")
        print("  2. Text message encryption")
        print("  3. File encryption")
        print("  4. Bit manipulation")
        print("  5. Key management")
        print("  6. DES step-by-step")
        print("  7. Error handling")
        print("  8. Performance")
        print("  9. Interactive demo")
        print("  all. Run all examples")
        
        choice = input("\nEnter example number (or 'all'): ").strip()
        
        if choice in examples:
            if choice == 'all':
                for func in examples.values():
                    if func is not None:
                        func()
            else:
                examples[choice]()
        else:
            print("Invalid choice. Running all examples...")
            for func in examples.values():
                if func is not None:
                    func()


if __name__ == "__main__":
    main()