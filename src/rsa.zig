const std = @import("std");

pub const RsaError = error{
    InvalidKeySize,
    InvalidKey,
    InvalidInput,
    OutOfMemory,
    KeyGenerationFailed,
    PrimalityTestFailed,
};

// RSA key structure
pub const RsaKey = struct {
    n: u64,        // modulus (p * q)
    e: u64,        // public exponent
    d: u64,        // private exponent
    p: u64,        // first prime
    q: u64,        // second prime
    
    const Self = @This();
    
    pub fn generateKey(key_size: u32, allocator: std.mem.Allocator) !Self {
        _ = allocator;
        
        if (key_size != 64) {
            return RsaError.InvalidKeySize;
        }
        
        var attempts: u32 = 0;
        while (attempts < 100) {
            // For 64-bit RSA, we need two different primes
            // Use smaller primes to avoid overflow issues
            const p = try generatePrime(16);
            var q = try generatePrime(16);
            
            // Ensure p != q
            while (p == q) {
                q = try generatePrime(16);
            }
            
            const n = p * q;
            const e: u64 = 65537; // Standard public exponent
            
            // Calculate totient: φ(n) = (p-1)(q-1)
            const phi = (p - 1) * (q - 1);
            
            // Ensure e and phi are coprime
            if (gcd(e, phi) != 1) {
                attempts += 1;
                continue;
            }
            
            // Calculate private exponent: d = e^(-1) mod φ(n)
            const d = modInverse(e, phi) catch {
                attempts += 1;
                continue;
            };
            
            return Self{
                .n = n,
                .e = e,
                .d = d,
                .p = p,
                .q = q,
            };
        }
        
        return RsaError.KeyGenerationFailed;
    }
    
    pub fn encrypt(self: *const Self, plaintext: u64) u64 {
        return modPow(plaintext, self.e, self.n);
    }
    
    pub fn decrypt(self: *const Self, ciphertext: u64) u64 {
        return modPow(ciphertext, self.d, self.n);
    }
    
    pub fn sign(self: *const Self, message: u64) u64 {
        return modPow(message, self.d, self.n);
    }
    
    pub fn verify(self: *const Self, signature: u64) u64 {
        return modPow(signature, self.e, self.n);
    }
};

// Miller-Rabin primality test
fn isProbablyPrime(n: u64, k: u32) bool {
    if (n < 2) return false;
    if (n == 2 or n == 3) return true;
    if (n % 2 == 0) return false;
    
    // Write n-1 as d * 2^r
    var d = n - 1;
    var r: u32 = 0;
    while (d % 2 == 0) {
        d /= 2;
        r += 1;
    }
    
    // Perform k rounds of testing
    var prng = std.Random.DefaultPrng.init(@intCast(std.time.timestamp()));
    const random = prng.random();
    
    for (0..k) |_| {
        const a = random.intRangeAtMost(u64, 2, n - 2);
        var x = modPow(a, d, n);
        
        if (x == 1 or x == n - 1) continue;
        
        var composite = true;
        for (0..r - 1) |_| {
            x = modPow(x, 2, n);
            if (x == n - 1) {
                composite = false;
                break;
            }
        }
        
        if (composite) return false;
    }
    
    return true;
}

// Generate a prime number of specified bit length
fn generatePrime(bits: u32) !u64 {
    if (bits > 32) {
        return RsaError.InvalidKeySize;
    }
    
    // Use a fixed seed for reproducible testing, but add some entropy
    var prng = std.Random.DefaultPrng.init(@intCast(std.time.timestamp() + @as(i64, @intCast(bits))));
    const random = prng.random();
    
    // For small bit sizes, use a simpler approach
    if (bits <= 16) {
        const small_primes = [_]u64{ 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997, 1009, 1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051, 1061, 1063, 1069, 1087, 1091, 1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163, 1171, 1181, 1187, 1193, 1201, 1213, 1217, 1223, 1229, 1231, 1237, 1249, 1259, 1277, 1279, 1283, 1289, 1291, 1297, 1301, 1303, 1307, 1319, 1321, 1327, 1361, 1367, 1373, 1381, 1399, 1409, 1423, 1427, 1429, 1433, 1439, 1447, 1451, 1453, 1459, 1471, 1481, 1483, 1487, 1489, 1493, 1499, 1511, 1523, 1531, 1543, 1549, 1553, 1559, 1567, 1571, 1579, 1583, 1597, 1601, 1607, 1609, 1613, 1619, 1621, 1627, 1637, 1657, 1663, 1667, 1669, 1693, 1697, 1699, 1709, 1721, 1723, 1733, 1741, 1747, 1753, 1759, 1777, 1783, 1787, 1789, 1801, 1811, 1823, 1831, 1847, 1861, 1867, 1871, 1873, 1877, 1879, 1889, 1901, 1907, 1913, 1931, 1933, 1949, 1951, 1973, 1979, 1987, 1993, 1997, 1999, 2003, 2011, 2017, 2027, 2029, 2039, 2053, 2063, 2069, 2081, 2083, 2087, 2089, 2099, 2111, 2113, 2129, 2131, 2137, 2141, 2143, 2153, 2161, 2179, 2203, 2207, 2213, 2221, 2237, 2239, 2243, 2251, 2267, 2269, 2273, 2281, 2287, 2293, 2297, 2309, 2311, 2333, 2339, 2341, 2347, 2351, 2357, 2371, 2377, 2381, 2383, 2389, 2393, 2399, 2411, 2417, 2423, 2437, 2441, 2447, 2459, 2467, 2473, 2477, 2503, 2521, 2531, 2539, 2543, 2549, 2551, 2557, 2579, 2591, 2593, 2609, 2617, 2621, 2633, 2647, 2657, 2659, 2663, 2671, 2677, 2683, 2687, 2689, 2693, 2699, 2707, 2711, 2713, 2719, 2729, 2731, 2741, 2749, 2753, 2767, 2777, 2789, 2791, 2797, 2801, 2803, 2819, 2833, 2837, 2843, 2851, 2857, 2861, 2879, 2887, 2897, 2903, 2909, 2917, 2927, 2939, 2953, 2957, 2963, 2969, 2971, 2999, 3001, 3011, 3019, 3023, 3037, 3041, 3049, 3061, 3067, 3079, 3083, 3089, 3109, 3119, 3121, 3137, 3163, 3167, 3169, 3181, 3187, 3191, 3203, 3209, 3217, 3221, 3229, 3251, 3253, 3257, 3259, 3271, 3299, 3301, 3307, 3313, 3319, 3323, 3329, 3331, 3343, 3347, 3359, 3361, 3371, 3373, 3389, 3391, 3407, 3413, 3433, 3449, 3457, 3461, 3463, 3467, 3469, 3491, 3499, 3511, 3517, 3527, 3529, 3533, 3539, 3541, 3547, 3557, 3559, 3571, 3581, 3583, 3593, 3607, 3613, 3617, 3623, 3631, 3637, 3643, 3659, 3671, 3673, 3677, 3691, 3697, 3701, 3709, 3719, 3727, 3733, 3739, 3761, 3767, 3769, 3779, 3793, 3797, 3803, 3821, 3823, 3833, 3847, 3851, 3853, 3863, 3877, 3881, 3889, 3907, 3911, 3917, 3919, 3923, 3929, 3931, 3943, 3947, 3967, 3989, 4001, 4003, 4007, 4013, 4019, 4021, 4027, 4049, 4051, 4057, 4073, 4079, 4091, 4093, 4099, 4111, 4127, 4129, 4133, 4139, 4153, 4157, 4159, 4177, 4201, 4211, 4217, 4219, 4229, 4231, 4241, 4243, 4253, 4259, 4261, 4271, 4273, 4283, 4289, 4297, 4327, 4337, 4339, 4349, 4357, 4363, 4373, 4391, 4397, 4409, 4421, 4423, 4441, 4447, 4451, 4457, 4463, 4481, 4483, 4493, 4507, 4513, 4517, 4519, 4523, 4547, 4549, 4561, 4567, 4583, 4591, 4597, 4603, 4621, 4637, 4639, 4643, 4649, 4651, 4657, 4663, 4673, 4679, 4691, 4703, 4721, 4723, 4729, 4733, 4751, 4759, 4783, 4787, 4789, 4793, 4799, 4801, 4813, 4817, 4831, 4861, 4871, 4877, 4889, 4903, 4909, 4919, 4931, 4933, 4937, 4943, 4951, 4957, 4967, 4969, 4973, 4987, 4993, 4999, 5003, 5009, 5011, 5021, 5023, 5039, 5051, 5059, 5077, 5081, 5087, 5099, 5101, 5107, 5113, 5119, 5147, 5153, 5167, 5171, 5179, 5189, 5197, 5209, 5227, 5231, 5233, 5237, 5261, 5273, 5279, 5281, 5297, 5303, 5309, 5323, 5333, 5347, 5351, 5381, 5387, 5393, 5399, 5407, 5413, 5417, 5419, 5431, 5437, 5441, 5443, 5449, 5471, 5477, 5479, 5483, 5501, 5503, 5507, 5519, 5521, 5527, 5531, 5557, 5563, 5569, 5573, 5581, 5591, 5623, 5639, 5641, 5647, 5651, 5653, 5657, 5659, 5669, 5683, 5689, 5693, 5701, 5711, 5717, 5737, 5741, 5743, 5749, 5779, 5783, 5787, 5791, 5801, 5807, 5813, 5821, 5827, 5839, 5843, 5849, 5851, 5857, 5861, 5867, 5869, 5879, 5881, 5897, 5903, 5923, 5927, 5939, 5953, 5981, 5987, 6007, 6011, 6029, 6037, 6043, 6047, 6053, 6067, 6073, 6079, 6089, 6091, 6101, 6113, 6121, 6131, 6133, 6143, 6151, 6163, 6173, 6197, 6199, 6203, 6211, 6217, 6221, 6229, 6247, 6257, 6263, 6269, 6271, 6277, 6287, 6299, 6301, 6311, 6317, 6323, 6329, 6337, 6343, 6353, 6359, 6361, 6367, 6373, 6379, 6389, 6397, 6421, 6427, 6449, 6451, 6469, 6473, 6481, 6491, 6521, 6529, 6547, 6551, 6553, 6563, 6569, 6571, 6577, 6581, 6599, 6607, 6619, 6637, 6653, 6659, 6661, 6673, 6679, 6689, 6691, 6701, 6703, 6709, 6719, 6733, 6737, 6761, 6763, 6779, 6781, 6791, 6793, 6803, 6823, 6827, 6829, 6833, 6841, 6857, 6863, 6869, 6871, 6883, 6899, 6907, 6911, 6917, 6947, 6949, 6959, 6961, 6967, 6971, 6977, 6983, 6991, 6997, 7001, 7013, 7019, 7027, 7039, 7043, 7057, 7069, 7079, 7103, 7109, 7121, 7127, 7129, 7151, 7159, 7177, 7187, 7193, 7207, 7211, 7213, 7219, 7229, 7237, 7243, 7247, 7253, 7283, 7297, 7307, 7309, 7321, 7331, 7333, 7349, 7351, 7369, 7393, 7411, 7417, 7433, 7451, 7457, 7459, 7477, 7481, 7487, 7489, 7499, 7507, 7517, 7523, 7529, 7537, 7541, 7547, 7549, 7559, 7561, 7573, 7577, 7583, 7589, 7591, 7603, 7607, 7621, 7639, 7643, 7649, 7669, 7673, 7681, 7687, 7691, 7699, 7703, 7717, 7723, 7727, 7741, 7753, 7757, 7759, 7789, 7793, 7817, 7823, 7829, 7841, 7853, 7867, 7873, 7877, 7879, 7883, 7901, 7907, 7919 };
        
        // Filter primes that fit in the bit range
        const shift_amount: u6 = @intCast(bits - 1);
        const min_val: u64 = @as(u64, 1) << shift_amount;
        const max_val: u64 = (@as(u64, 1) << @intCast(bits)) - 1;
        
        var valid_primes = std.ArrayList(u64).init(std.heap.page_allocator);
        defer valid_primes.deinit();
        
        for (small_primes) |prime| {
            if (prime >= min_val and prime <= max_val) {
                valid_primes.append(prime) catch break;
            }
        }
        
        if (valid_primes.items.len > 0) {
            const index = random.intRangeAtMost(usize, 0, valid_primes.items.len - 1);
            return valid_primes.items[index];
        }
    }
    
    // Fallback to probabilistic generation for larger bit sizes
    const shift_amount: u6 = @intCast(bits - 1);
    const min_val: u64 = @as(u64, 1) << shift_amount;
    const max_val: u64 = (@as(u64, 1) << @intCast(bits)) - 1;
    
    var attempts: u32 = 0;
    while (attempts < 1000) {
        var candidate = random.intRangeAtMost(u64, min_val, max_val);
        
        // Ensure it's odd
        candidate |= 1;
        
        if (isProbablyPrime(candidate, 10)) {
            return candidate;
        }
        
        attempts += 1;
    }
    
    return RsaError.KeyGenerationFailed;
}

// Modular exponentiation: (base^exp) mod m
fn modPow(base: u64, exp: u64, modulus: u64) u64 {
    if (modulus == 1) return 0;
    
    var result: u64 = 1;
    var base_mod = base % modulus;
    var exp_remaining = exp;
    
    while (exp_remaining > 0) {
        if (exp_remaining % 2 == 1) {
            result = mulMod(result, base_mod, modulus);
        }
        exp_remaining >>= 1;
        base_mod = mulMod(base_mod, base_mod, modulus);
    }
    
    return result;
}

// Safe modular multiplication to avoid overflow
fn mulMod(a: u64, b: u64, modulus: u64) u64 {
    // Use 128-bit arithmetic to avoid overflow
    const result: u128 = @as(u128, a) * @as(u128, b);
    return @intCast(result % modulus);
}

// Extended Euclidean Algorithm to find modular inverse
fn modInverse(a: u64, m: u64) !u64 {
    if (gcd(a, m) != 1) {
        return RsaError.InvalidKey;
    }
    
    var old_r: i128 = @intCast(a);
    var r: i128 = @intCast(m);
    var old_s: i128 = 1;
    var s: i128 = 0;
    
    while (r != 0) {
        const quotient = @divFloor(old_r, r);
        
        const temp_r = r;
        r = old_r - quotient * r;
        old_r = temp_r;
        
        const temp_s = s;
        s = old_s - quotient * s;
        old_s = temp_s;
    }
    
    if (old_s < 0) {
        old_s += @intCast(m);
    }
    
    return @intCast(old_s);
}

// Greatest Common Divisor
fn gcd(a: u64, b: u64) u64 {
    var x = a;
    var y = b;
    
    while (y != 0) {
        const temp = y;
        y = x % y;
        x = temp;
    }
    
    return x;
}

// PEM encoding/decoding for RSA keys
pub const PemError = error{
    InvalidFormat,
    InvalidBase64,
    OutOfMemory,
};

pub fn encodePem(key: RsaKey, allocator: std.mem.Allocator) ![]u8 {
    // Simple DER encoding for RSA private key
    // This is a simplified version - real DER encoding is more complex
    var der_data = std.ArrayList(u8).init(allocator);
    defer der_data.deinit();
    
    // Add key components as big-endian bytes
    try appendU64BigEndian(&der_data, key.n);
    try appendU64BigEndian(&der_data, key.e);
    try appendU64BigEndian(&der_data, key.d);
    try appendU64BigEndian(&der_data, key.p);
    try appendU64BigEndian(&der_data, key.q);
    
    // Base64 encode
    const base64 = @import("base64.zig");
    const encoded = try base64.encodeAlloc(allocator, der_data.items);
    
    // Format as PEM
    var result = std.ArrayList(u8).init(allocator);
    try result.appendSlice("-----BEGIN RSA PRIVATE KEY-----\n");
    
    // Add line breaks every 64 characters
    var i: usize = 0;
    while (i < encoded.len) {
        const end = @min(i + 64, encoded.len);
        try result.appendSlice(encoded[i..end]);
        try result.append('\n');
        i = end;
    }
    
    try result.appendSlice("-----END RSA PRIVATE KEY-----\n");
    
    allocator.free(encoded);
    return result.toOwnedSlice();
}

fn appendU64BigEndian(list: *std.ArrayList(u8), value: u64) !void {
    const bytes = std.mem.toBytes(value);
    // Convert to big-endian
    for (0..8) |i| {
        try list.append(bytes[7 - i]);
    }
}

pub fn decodePem(pem_data: []const u8, allocator: std.mem.Allocator) !RsaKey {
    // Find the base64 content between PEM headers
    const begin_marker = "-----BEGIN RSA PRIVATE KEY-----";
    const end_marker = "-----END RSA PRIVATE KEY-----";
    
    const begin_pos = std.mem.indexOf(u8, pem_data, begin_marker) orelse return PemError.InvalidFormat;
    const end_pos = std.mem.indexOf(u8, pem_data, end_marker) orelse return PemError.InvalidFormat;
    
    const base64_content = pem_data[begin_pos + begin_marker.len..end_pos];
    
    // Decode base64
    const base64 = @import("base64.zig");
    const der_data = base64.decodeAlloc(allocator, base64_content) catch return PemError.InvalidBase64;
    defer allocator.free(der_data);
    
    // Parse DER data (simplified)
    if (der_data.len < 40) { // 5 * 8 bytes
        return PemError.InvalidFormat;
    }
    
    var key = RsaKey{
        .n = 0,
        .e = 0,
        .d = 0,
        .p = 0,
        .q = 0,
    };
    
    // Read big-endian u64 values
    key.n = std.mem.readInt(u64, der_data[0..8], .big);
    key.e = std.mem.readInt(u64, der_data[8..16], .big);
    key.d = std.mem.readInt(u64, der_data[16..24], .big);
    key.p = std.mem.readInt(u64, der_data[24..32], .big);
    key.q = std.mem.readInt(u64, der_data[32..40], .big);
    
    return key;
}

// Test primality function for external use
pub fn testPrimality(n: u64, probability: f64) bool {
    // Convert probability to number of rounds
    // Higher probability requires more rounds
    const rounds: u32 = if (probability >= 0.99) 20 else if (probability >= 0.95) 10 else 5;
    return isProbablyPrime(n, rounds);
}

// Utility function to check if a number is prime (for testing)
pub fn isPrime(n: u64) bool {
    return isProbablyPrime(n, 20); // High confidence
}