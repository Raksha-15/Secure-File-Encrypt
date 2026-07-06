import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

CHUNK_SIZE = 64 * 1024  
SALT_SIZE = 16          
NONCE_SIZE = 12         
KEY_SIZE = 32           
ITERATIONS = 100_000    

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS
    )
    return kdf.derive(password.encode())

def encrypt_file(source_path: str, dest_path: str, password: str):
    """Encrypts a file and ensures data is written completely."""
    print(f"[DEBUG] Starting encryption on: {source_path}")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    # Using 'with' guarantees the files are strictly closed and locked to disk when finished
    with open(source_path, 'rb') as f_in:
        with open(dest_path, 'wb') as f_out:
            f_out.write(salt)
            f_out.write(nonce)

            while True:
                chunk = f_in.read(CHUNK_SIZE)
                if not chunk:
                    break
                
                encrypted_chunk = aesgcm.encrypt(nonce, chunk, None)
                f_out.write(len(encrypted_chunk).to_bytes(4, byteorder='big'))
                f_out.write(encrypted_chunk)
            
            f_out.flush()
            os.fsync(f_out.fileno()) # Forces the operating system to physically write to disk immediately
    print(f"[DEBUG] Encryption finished. Saved to: {dest_path}")

def decrypt_file(source_path: str, dest_path: str, password: str):
    """Decrypts a file, forces an absolute OS filesystem sync, and tracks byte processing."""
    print(f"[DEBUG] Starting decryption on: {source_path}")
    
    with open(source_path, 'rb') as f_in:
        salt = f_in.read(SALT_SIZE)
        nonce = f_in.read(NONCE_SIZE)

        key = derive_key(password, salt)
        aesgcm = AESGCM(key)

        with open(dest_path, 'wb') as f_out:
            chunk_count = 0
            while True:
                size_bytes = f_in.read(4)
                if not size_bytes:
                    break 
                
                chunk_size = int.from_bytes(size_bytes, byteorder='big')
                encrypted_chunk = f_in.read(chunk_size)

                try:
                    decrypted_chunk = aesgcm.decrypt(nonce, encrypted_chunk, None)
                    f_out.write(decrypted_chunk)
                    chunk_count += 1
                    print(f"[DEBUG] Decrypted chunk #{chunk_count}: wrote {len(decrypted_chunk)} bytes.")
                except Exception as e:
                    raise ValueError("Decryption failed. Incorrect password or corrupted file data.") from e
            
            f_out.flush()
            os.fsync(f_out.fileno()) # Hard force writing data to disk right now
            
    print(f"[DEBUG] Decryption finished cleanly. Total chunks processed: {chunk_count}. Saved to: {dest_path}")

if __name__ == "__main__":
    print("Crypto Engine updated successfully.")