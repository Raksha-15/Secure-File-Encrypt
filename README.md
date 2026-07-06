# AES-256 Secure File Crypt App

A robust, enterprise-grade file encryption and decryption utility. This application combines the security of **AES-256-GCM (Authenticated Encryption)** with a clean, user-friendly Graphical User Interface (GUI) built using Python and Tkinter.

## Key Features

- **Authenticated Encryption (AES-GCM):** Protects both file confidentiality and integrity. If a single bit of the encrypted file is altered or tampered with, the application will flag it and refuse decryption.
- **Memory-Safe Chunk Streaming:** Files are read, processed, and written in small sequential blocks (64KB). This allows you to safely encrypt files of any size (e.g., 20GB videos) without overloading system RAM.
- **Strong Key Derivation (PBKDF2):** Passwords are securely transformed into cryptographic keys using PBKDF2 with SHA-256 over 100,000 iterations and a unique cryptographic salt, offering high resilience against brute-force attacks.
- **Zero-Footprint Storage:** Temporary data arrays are purged immediately after computation to prevent structural memory leakage.

---

## Technical Architecture

When a file is encrypted, it is structured on the disk into specific metadata zones. This exact formatting allows the engine to parse and verify the parameters prior to reading the structural ciphertext.

### Encrypted File Layout (.enc)