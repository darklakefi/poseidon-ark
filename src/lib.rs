use pinocchio::syscalls::sol_poseidon;

pub struct Poseidon;

impl Poseidon {
    pub fn new() -> Poseidon {
        Poseidon
    }

    /// Hash function that uses Solana's native Poseidon syscall
    pub fn hash_bytes(&self, inputs: &[&[u8; 32]]) -> Result<[u8; 32], String> {
        if inputs.is_empty() {
            return Err("Empty input".to_string());
        }
        
        if inputs.len() > 12 {
            return Err("Too many inputs (max 12)".to_string());
        }
        
        // Convert &[u8; 32] to &[u8] slices
        // The syscall expects a pointer to an array of slice metadata (ptr + len pairs)
        let slices: Vec<&[u8]> = inputs.iter().map(|arr| &arr[..]).collect();
        
        let mut result = [0u8; 32];
        
        // Call the syscall
        // Parameters: Bn254X5 = 0
        // Endianness: BigEndian = 0  
        unsafe {
            let ret = sol_poseidon(
                0,  // POSEIDON_PARAMETERS_BN254_X5
                0,  // POSEIDON_ENDIANNESS_BIG_ENDIAN
                slices.as_ptr() as *const _ as *const u8,
                slices.len() as u64,
                result.as_mut_ptr(),
            );
            
            if ret != 0 {
                return Err(format!("Poseidon syscall failed with code: {}", ret));
            }
        }
        
        Ok(result)
    }
}