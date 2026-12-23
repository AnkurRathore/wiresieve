///Calculates the Shannon entropy of a given byte sequence.
/// Returns a value between 0.0(uniform) and 0.8(strong encryption)
pub fn calculate_shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }

    //1.  Count byte frequencies (256 possible byte values)
    let mut frequencies = [0u32; 256];
    for &byte in data {
        frequencies[byte as usize] += 1;
    }

    // 2. Compute Shannon Entropy: - Σ (p_i * log2(p_i))
    let len = data.len() as f32;
    let mut entropy = 0.0f32;

    for &count in &frequencies {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }

    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_entropy() {
        // All identical bytes have zero surprise/entropy
        let zeros = [0u8; 100];
        assert_eq!(calculate_shannon_entropy(&zeros), 0.0);

        let repeated = [b'A'; 256];
        assert_eq!(calculate_shannon_entropy(&repeated), 0.0);
    }

    #[test]
    fn test_maximum_entropy() {
        // 256 unique bytes have maximum possible entropy of log2(256) = 8.0
        let mut uniform = [0u8; 256];
        for i in 0..256 {
            uniform[i] = i as u8;
        }
        let entropy = calculate_shannon_entropy(&uniform);
        assert!((entropy - 8.0).abs() < 0.0001);
    }

    #[test]
    fn test_plain_ascii_http() {
        // Human-readable HTTP text should have low-to-moderate entropy (~3.5 to 4.5)
        let http_request =
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\n\r\n";
        let entropy = calculate_shannon_entropy(http_request);
        assert!(
            entropy > 3.0 && entropy < 5.0,
            "Expected HTTP entropy ~3.5-5.0, got {}",
            entropy
        );
    }
}
