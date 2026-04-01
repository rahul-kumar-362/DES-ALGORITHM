#!/usr/bin/env python3
"""
DES Performance Tests

This module benchmarks the DES implementation for speed, memory usage,
and correctness under various conditions.

Author: Claude Code Max HYPER BEAST MODE
Date: 2024
"""

import time
import sys
import os
import statistics
import random
import hashlib
from typing import List, Tuple, Dict, Any
from des import DES
from des_utils import generate_random_key, pad_data


class DESBenchmark:
    """Benchmark suite for DES implementation."""
    
    def __init__(self):
        """Initialize benchmark suite."""
        self.results = {}
        self.key = generate_random_key()
        self.des = DES(self.key)
    
    def benchmark_encryption_speed(self, data_sizes: List[int] = None) -> Dict[str, Any]:
        """
        Benchmark encryption speed for different data sizes.
        
        Args:
            data_sizes: List of data sizes in bytes to test
            
        Returns:
            Dictionary with benchmark results
        """
        if data_sizes is None:
            data_sizes = [64, 256, 1024, 4096, 16384, 65536]  # 64B to 64KB
        
        print("\n" + "=" * 60)
        print("Encryption Speed Benchmark")
        print("=" * 60)
        
        results = {
            'data_sizes': data_sizes,
            'encryption_times': [],
            'throughput_kbps': [],
            'throughput_mbps': []
        }
        
        print(f"{'Size (bytes)':>12} {'Time (ms)':>12} {'Throughput (KB/s)':>18} {'Throughput (MB/s)':>18}")
        print("-" * 70)
        
        for size in data_sizes:
            # Generate random data
            data = os.urandom(size)
            
            # Warm up (run once to compile/initialize)
            _ = self.des.encrypt_block(data)
            
            # Run multiple iterations for accuracy
            iterations = max(1, min(100, 1000000 // size))
            times = []
            
            for _ in range(iterations):
                start = time.perf_counter()
                encrypted = self.des.encrypt_block(data)
                end = time.perf_counter()
                times.append(end - start)
            
            # Calculate statistics
            avg_time = statistics.mean(times) * 1000  # ms
            throughput_kbps = (size * iterations) / sum(times) / 1024  # KB/s
            throughput_mbps = throughput_kbps / 1024  # MB/s
            
            results['encryption_times'].append(avg_time)
            results['throughput_kbps'].append(throughput_kbps)
            results['throughput_mbps'].append(throughput_mbps)
            
            print(f"{size:12} {avg_time:12.3f} {throughput_kbps:18.2f} {throughput_mbps:18.4f}")
        
        self.results['encryption_speed'] = results
        return results
    
    def benchmark_decryption_speed(self, data_sizes: List[int] = None) -> Dict[str, Any]:
        """
        Benchmark decryption speed for different data sizes.
        
        Args:
            data_sizes: List of data sizes in bytes to test
            
        Returns:
            Dictionary with benchmark results
        """
        if data_sizes is None:
            data_sizes = [64, 256, 1024, 4096, 16384, 65536]
        
        print("\n" + "=" * 60)
        print("Decryption Speed Benchmark")
        print("=" * 60)
        
        results = {
            'data_sizes': data_sizes,
            'decryption_times': [],
            'throughput_kbps': [],
            'throughput_mbps': []
        }
        
        print(f"{'Size (bytes)':>12} {'Time (ms)':>12} {'Throughput (KB/s)':>18} {'Throughput (MB/s)':>18}")
        print("-" * 70)
        
        for size in data_sizes:
            # Generate random data and encrypt it first
            data = os.urandom(size)
            encrypted = self.des.encrypt_block(data)
            
            # Warm up
            _ = self.des.decrypt_block(encrypted)
            
            # Run multiple iterations
            iterations = max(1, min(100, 1000000 // size))
            times = []
            
            for _ in range(iterations):
                start = time.perf_counter()
                decrypted = self.des.decrypt_block(encrypted)
                end = time.perf_counter()
                times.append(end - start)
            
            # Calculate statistics
            avg_time = statistics.mean(times) * 1000  # ms
            throughput_kbps = (size * iterations) / sum(times) / 1024  # KB/s
            throughput_mbps = throughput_kbps / 1024  # MB/s
            
            results['decryption_times'].append(avg_time)
            results['throughput_kbps'].append(throughput_kbps)
            results['throughput_mbps'].append(throughput_mbps)
            
            print(f"{size:12} {avg_time:12.3f} {throughput_kbps:18.2f} {throughput_mbps:18.4f}")
        
        self.results['decryption_speed'] = results
        return results
    
    def benchmark_key_schedule(self, num_keys: int = 1000) -> Dict[str, Any]:
        """
        Benchmark key schedule generation speed.
        
        Args:
            num_keys: Number of keys to test
            
        Returns:
            Dictionary with benchmark results
        """
        print("\n" + "=" * 60)
        print("Key Schedule Generation Benchmark")
        print("=" * 60)
        
        # Generate random keys
        keys = [generate_random_key() for _ in range(num_keys)]
        
        # Time key schedule generation
        start = time.perf_counter()
        
        for key in keys:
            des = DES(key)  # This generates round keys
        
        end = time.perf_counter()
        
        total_time = end - start
        avg_time_per_key = total_time / num_keys * 1000  # ms
        keys_per_second = num_keys / total_time
        
        results = {
            'num_keys': num_keys,
            'total_time_seconds': total_time,
            'avg_time_per_key_ms': avg_time_per_key,
            'keys_per_second': keys_per_second
        }
        
        print(f"Number of keys: {num_keys}")
        print(f"Total time: {total_time:.4f} seconds")
        print(f"Average time per key: {avg_time_per_key:.4f} ms")
        print(f"Keys per second: {keys_per_second:.2f}")
        
        self.results['key_schedule'] = results
        return results
    
    def benchmark_memory_usage(self) -> Dict[str, Any]:
        """
        Benchmark memory usage of DES components.
        
        Returns:
            Dictionary with memory usage results
        """
        print("\n" + "=" * 60)
        print("Memory Usage Benchmark")
        print("=" * 60)
        
        import sys
        
        # Measure memory of DES instance
        des = DES(self.key)
        des_size = sys.getsizeof(des)
        
        # Measure components
        round_keys_size = sys.getsizeof(des.round_keys)
        key_size = sys.getsizeof(self.key)
        
        # Estimate S-box memory (8 boxes * 4 rows * 16 columns * 4 bytes)
        sbox_estimate = 8 * 4 * 16 * 4  # ~2KB
        
        # Estimate permutation tables memory
        tables_estimate = (
            len(des.IP) + len(des.IP_INV) + len(des.E) + 
            len(des.P) + len(des.PC1) + len(des.PC2)
        ) * 4  # Each entry is 4 bytes
        
        results = {
            'des_instance_bytes': des_size,
            'round_keys_bytes': round_keys_size,
            'key_bytes': key_size,
            'sbox_estimate_bytes': sbox_estimate,
            'tables_estimate_bytes': tables_estimate,
            'total_estimate_bytes': des_size + sbox_estimate + tables_estimate
        }
        
        print(f"DES instance: {des_size:,} bytes")
        print(f"Round keys: {round_keys_size:,} bytes")
        print(f"Key: {key_size:,} bytes")
        print(f"S-boxes (estimate): {sbox_estimate:,} bytes")
        print(f"Permutation tables (estimate): {tables_estimate:,} bytes")
        print(f"Total estimated memory: {results['total_estimate_bytes']:,} bytes")
        
        self.results['memory_usage'] = results
        return results
    
    def benchmark_concurrent_operations(self, num_threads: int = 4, 
                                       data_size: int = 1024) -> Dict[str, Any]:
        """
        Benchmark concurrent encryption operations.
        
        Args:
            num_threads: Number of concurrent threads
            data_size: Size of data to encrypt per thread
            
        Returns:
            Dictionary with benchmark results
        """
        print("\n" + "=" * 60)
        print(f"Concurrent Operations Benchmark ({num_threads} threads)")
        print("=" * 60)
        
        import threading
        import queue
        
        results = {
            'num_threads': num_threads,
            'data_size': data_size,
            'sequential_time': 0,
            'concurrent_time': 0,
            'speedup': 0
        }
        
        # Generate test data
        test_data = [os.urandom(data_size) for _ in range(num_threads)]
        
        # Sequential benchmark
        start = time.perf_counter()
        for data in test_data:
            _ = self.des.encrypt_block(data)
        sequential_time = time.perf_counter() - start
        
        # Concurrent benchmark
        results_queue = queue.Queue()
        
        def worker(data, result_queue):
            """Worker function for concurrent encryption."""
            result = self.des.encrypt_block(data)
            result_queue.put(len(result))
        
        threads = []
        start = time.perf_counter()
        
        for data in test_data:
            thread = threading.Thread(target=worker, args=(data, results_queue))
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        concurrent_time = time.perf_counter() - start
        
        # Calculate speedup
        speedup = sequential_time / concurrent_time if concurrent_time > 0 else 0
        
        results.update({
            'sequential_time': sequential_time,
            'concurrent_time': concurrent_time,
            'speedup': speedup
        })
        
        print(f"Sequential time: {sequential_time:.4f} seconds")
        print(f"Concurrent time: {concurrent_time:.4f} seconds")
        print(f"Speedup: {speedup:.2f}x")
        print(f"Efficiency: {(speedup / num_threads * 100):.1f}%")
        
        self.results['concurrent_operations'] = results
        return results
    
    def benchmark_correctness(self, num_tests: int = 1000) -> Dict[str, Any]:
        """
        Benchmark correctness with random data.
        
        Args:
            num_tests: Number of random tests to perform
            
        Returns:
            Dictionary with correctness results
        """
        print("\n" + "=" * 60)
        print("Correctness Benchmark")
        print("=" * 60)
        
        passed = 0
        failed = 0
        errors = []
        
        for i in range(num_tests):
            try:
                # Generate random data size (1-8192 bytes)
                data_size = random.randint(1, 8192)
                data = os.urandom(data_size)
                
                # Encrypt and decrypt
                encrypted = self.des.encrypt_block(data)
                decrypted = self.des.decrypt_block(encrypted)
                
                # Verify
                if data == decrypted:
                    passed += 1
                else:
                    failed += 1
                    errors.append(f"Test {i}: Data mismatch")
                    
            except Exception as e:
                failed += 1
                errors.append(f"Test {i}: {str(e)}")
        
        results = {
            'total_tests': num_tests,
            'passed': passed,
            'failed': failed,
            'success_rate': (passed / num_tests * 100) if num_tests > 0 else 0,
            'errors': errors[:10]  # Only keep first 10 errors
        }
        
        print(f"Total tests: {num_tests}")
        print(f"Passed: {passed}")
        print(f"Failed: {failed}")
        print(f"Success rate: {results['success_rate']:.2f}%")
        
        if errors:
            print(f"\nFirst {len(errors)} errors:")
            for error in errors[:5]:
                print(f"  {error}")
        
        self.results['correctness'] = results
        return results
    
    def benchmark_avalanche_effect(self, num_tests: int = 100) -> Dict[str, Any]:
        """
        Benchmark avalanche effect (small changes cause large output differences).
        
        Args:
            num_tests: Number of tests to perform
            
        Returns:
            Dictionary with avalanche effect results
        """
        print("\n" + "=" * 60)
        print("Avalanche Effect Benchmark")
        print("=" * 60)
        
        bit_differences = []
        
        for _ in range(num_tests):
            # Generate random data
            data1 = os.urandom(8)  # 64-bit block
            
            # Create slightly different data (flip one random bit)
            data2 = bytearray(data1)
            byte_pos = random.randint(0, 7)
            bit_pos = random.randint(0, 7)
            data2[byte_pos] ^= (1 << bit_pos)
            data2 = bytes(data2)
            
            # Encrypt both
            cipher1 = self.des.encrypt(data1)
            cipher2 = self.des.encrypt(data2)
            
            # Calculate Hamming distance
            diff_bits = sum(bin(b1 ^ b2).count('1') 
                          for b1, b2 in zip(cipher1, cipher2))
            
            bit_differences.append(diff_bits)
        
        # Calculate statistics
        avg_diff = statistics.mean(bit_differences)
        std_diff = statistics.stdev(bit_differences) if len(bit_differences) > 1 else 0
        min_diff = min(bit_differences)
        max_diff = max(bit_differences)
        
        # Ideal avalanche: about 32 bits different (half of 64)
        ideal = 32
        deviation = abs(avg_diff - ideal)
        
        results = {
            'num_tests': num_tests,
            'avg_bit_difference': avg_diff,
            'std_bit_difference': std_diff,
            'min_bit_difference': min_diff,
            'max_bit_difference': max_diff,
            'ideal_avalanche': ideal,
            'deviation_from_ideal': deviation,
            'bit_differences': bit_differences[:20]  # Keep first 20 for analysis
        }
        
        print(f"Number of tests: {num_tests}")
        print(f"Average bit difference: {avg_diff:.2f} bits")
        print(f"Standard deviation: {std_diff:.2f} bits")
        print(f"Minimum difference: {min_diff} bits")
        print(f"Maximum difference: {max_diff} bits")
        print(f"Ideal avalanche: {ideal} bits (50% of 64)")
        print(f"Deviation from ideal: {deviation:.2f} bits")
        
        # Histogram
        print("\nHistogram of bit differences:")
        bins = [0, 10, 20, 30, 40, 50, 60, 64]
        for i in range(len(bins) - 1):
            count = sum(1 for d in bit_differences if bins[i] <= d < bins[i+1])
            percentage = (count / num_tests) * 100
            bar = '█' * int(percentage / 2)
            print(f"  {bins[i]:2d}-{bins[i+1]:2d} bits: {count:3d} tests {percentage:5.1f}% {bar}")
        
        self.results['avalanche_effect'] = results
        return results
    
    def benchmark_different_keys(self, num_keys: int = 100) -> Dict[str, Any]:
        """
        Benchmark performance with different keys.
        
        Args:
            num_keys: Number of different keys to test
            
        Returns:
            Dictionary with benchmark results
        """
        print("\n" + "=" * 60)
        print("Different Keys Benchmark")
        print("=" * 60)
        
        encryption_times = []
        decryption_times = []
        
        test_data = os.urandom(1024)  # 1KB test data
        
        for i in range(num_keys):
            # Generate new key
            key = generate_random_key()
            des = DES(key)
            
            # Time encryption
            start = time.perf_counter()
            encrypted = des.encrypt_block(test_data)
            encryption_time = time.perf_counter() - start
            
            # Time decryption
            start = time.perf_counter()
            _ = des.decrypt_block(encrypted)
            decryption_time = time.perf_counter() - start
            
            encryption_times.append(encryption_time)
            decryption_times.append(decryption_time)
        
        # Calculate statistics
        enc_avg = statistics.mean(encryption_times) * 1000  # ms
        enc_std = statistics.stdev(encryption_times) * 1000 if len(encryption_times) > 1 else 0
        
        dec_avg = statistics.mean(decryption_times) * 1000  # ms
        dec_std = statistics.stdev(decryption_times) * 1000 if len(decryption_times) > 1 else 0
        
        results = {
            'num_keys': num_keys,
            'encryption_avg_ms': enc_avg,
            'encryption_std_ms': enc_std,
            'decryption_avg_ms': dec_avg,
            'decryption_std_ms': dec_std,
            'encryption_times_ms': [t * 1000 for t in encryption_times[:20]],
            'decryption_times_ms': [t * 1000 for t in decryption_times[:20]]
        }
        
        print(f"Number of keys: {num_keys}")
        print(f"Encryption - Average: {enc_avg:.3f} ms, Std Dev: {enc_std:.3f} ms")
        print(f"Decryption - Average: {dec_avg:.3f} ms, Std Dev: {dec_std:.3f} ms")
        print(f"Data size: {len(test_data)} bytes")
        
        self.results['different_keys'] = results
        return results
    
    def run_all_benchmarks(self) -> Dict[str, Any]:
        """
        Run all benchmarks and return comprehensive results.
        
        Returns:
            Dictionary with all benchmark results
        """
        print("DES Performance Benchmark Suite")
        print("=" * 60)
        print(f"Python version: {sys.version}")
        print(f"Platform: {sys.platform}")
        print()
        
        # Run all benchmarks
        self.benchmark_encryption_speed()
        self.benchmark_decryption_speed()
        self.benchmark_key_schedule()
        self.benchmark_memory_usage()
        self.benchmark_correctness(num_tests=100)
        self.benchmark_avalanche_effect(num_tests=50)
        self.benchmark_different_keys(num_keys=50)
        
        # Concurrent operations (optional, can be slow)
        try:
            self.benchmark_concurrent_operations(num_threads=4, data_size=1024)
        except Exception as e:
            print(f"\nConcurrent benchmark skipped: {e}")
        
        return self.results
    
    def generate_report(self, output_file: str = "des_benchmark_report.txt"):
        """
        Generate a comprehensive benchmark report.
        
        Args:
            output_file: Path to output report file
        """
        if not self.results:
            print("No benchmark results available. Run benchmarks first.")
            return
        
        with open(output_file, 'w') as f:
            f.write("DES Implementation Benchmark Report\n")
            f.write("=" * 60 + "\n\n")
            f.write(f"Generated: {time.ctime()}\n")
            f.write(f"Python: {sys.version}\n")
            f.write(f"Platform: {sys.platform}\n\n")
            
            # Summary section
            f.write("SUMMARY\n")
            f.write("-" * 60 + "\n\n")
            
            if 'encryption_speed' in self.results:
                enc = self.results['encryption_speed']
                if enc['throughput_kbps']:
                    avg_throughput = statistics.mean(enc['throughput_kbps'])
                    f.write(f"Average encryption throughput: {avg_throughput:.2f} KB/s\n")
            
            if 'decryption_speed' in self.results:
                dec = self.results['decryption_speed']
                if dec['throughput_kbps']:
                    avg_throughput = statistics.mean(dec['throughput_kbps'])
                    f.write(f"Average decryption throughput: {avg_throughput:.2f} KB/s\n")
            
            if 'correctness' in self.results:
                corr = self.results['correctness']
                f.write(f"Correctness: {corr['success_rate']:.2f}% ({corr['passed']}/{corr['total_tests']})\n")
            
            if 'memory_usage' in self.results:
                mem = self.results['memory_usage']
                f.write(f"Estimated memory usage: {mem['total_estimate_bytes']:,} bytes\n")
            
            f.write("\n" + "=" * 60 + "\n\n")
            
            # Detailed results
            for benchmark_name, results in self.results.items():
                f.write(f"{benchmark_name.upper().replace('_', ' ')}\n")
                f.write("-" * 40 + "\n")
                
                # Write results in a readable format
                if isinstance(results, dict):
                    for key, value in results.items():
                        if isinstance(value, list):
                            f.write(f"{key}: {len(value)} items\n")
                            if len(value) <= 10:
                                for i, item in enumerate(value[:10]):
                                    f.write(f"  [{i}] {item}\n")
                        else:
                            f.write(f"{key}: {value}\n")
                else:
                    f.write(f"Results: {results}\n")
                
                f.write("\n")
        
        print(f"\nBenchmark report saved to: {output_file}")


def quick_benchmark():
    """Run a quick benchmark for immediate feedback."""
    print("Quick DES Benchmark")
    print("=" * 60)
    
    benchmark = DESBenchmark()
    
    # Quick encryption test
    data = os.urandom(1024)  # 1KB
    des = DES(b'12345678')
    
    # Single run
    start = time.perf_counter()
    encrypted = des.encrypt_block(data)
    enc_time = time.perf_counter() - start
    
    start = time.perf_counter()
    decrypted = des.decrypt_block(encrypted)
    dec_time = time.perf_counter() - start
    
    print(f"1KB encryption: {enc_time*1000:.2f} ms ({1024/enc_time/1024:.2f} KB/s)")
    print(f"1KB decryption: {dec_time*1000:.2f} ms ({1024/dec_time/1024:.2f} KB/s)")
    
    # Verify correctness
    if data == decrypted:
        print("✅ Correctness: PASS")
    else:
        print("❌ Correctness: FAIL")
    
    # Memory usage
    import sys
    print(f"\nMemory usage:")
    print(f"  DES instance: {sys.getsizeof(des):,} bytes")
    print(f"  16 round keys: {sys.getsizeof(des.round_keys):,} bytes")
    
    return {
        'encryption_time_ms': enc_time * 1000,
        'decryption_time_ms': dec_time * 1000,
        'encryption_throughput_kbps': 1024 / enc_time / 1024,
        'decryption_throughput_kbps': 1024 / dec_time / 1024,
        'correct': data == decrypted
    }


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="DES Performance Benchmark")
    parser.add_argument("--quick", action="store_true", help="Run quick benchmark")
    parser.add_argument("--full", action="store_true", help="Run full benchmark suite")
    parser.add_argument("--report", type=str, help="Generate report to file")
    parser.add_argument("--test", type=str, choices=[
        'encryption', 'decryption', 'key', 'memory', 
        'correctness', 'avalanche', 'concurrent', 'keys'
    ], help="Run specific test")
    
    args = parser.parse_args()
    
    if args.quick or (not args.full and not args.test):
        # Default: quick benchmark
        quick_benchmark()
    
    elif args.full:
        # Full benchmark suite
        benchmark = DESBenchmark()
        results = benchmark.run_all_benchmarks()
        
        if args.report:
            benchmark.generate_report(args.report)
    
    elif args.test:
        # Specific test
        benchmark = DESBenchmark()
        
        if args.test == 'encryption':
            benchmark.benchmark_encryption_speed()
        elif args.test == 'decryption':
            benchmark.benchmark_decryption_speed()
        elif args.test == 'key':
            benchmark.benchmark_key_schedule()
        elif args.test == 'memory':
            benchmark.benchmark_memory_usage()
        elif args.test == 'correctness':
            benchmark.benchmark_correctness()
        elif args.test == 'avalanche':
            benchmark.benchmark_avalanche_effect()
        elif args.test == 'concurrent':
            benchmark.benchmark_concurrent_operations()
        elif args.test == 'keys':
            benchmark.benchmark_different_keys()
        
        if args.report:
            benchmark.generate_report(args.report)
    
    else:
        # Show help
        parser.print_help()