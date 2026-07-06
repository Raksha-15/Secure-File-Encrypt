import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# --- CRYPTOGRAPHIC CORE FUNCTIONS ---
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
    if os.path.getsize(source_path) == 0:
        raise ValueError("The selected source file is completely empty! Put text in it first.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    with open(source_path, 'rb') as f_in, open(dest_path, 'wb') as f_out:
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
        os.fsync(f_out.fileno())

def decrypt_file(source_path: str, dest_path: str, password: str):
    if os.path.getsize(source_path) == 0:
        raise ValueError("The file you selected to decrypt is completely empty (0 bytes).")

    with open(source_path, 'rb') as f_in, open(dest_path, 'wb') as f_out:
        salt = f_in.read(SALT_SIZE)
        nonce = f_in.read(NONCE_SIZE)

        if len(salt) < SALT_SIZE or len(nonce) < NONCE_SIZE:
            raise ValueError("File is too short to contain valid encryption headers.")

        key = derive_key(password, salt)
        aesgcm = AESGCM(key)
        chunks_written = 0

        while True:
            size_bytes = f_in.read(4)
            if not size_bytes:
                break 
            
            chunk_size = int.from_bytes(size_bytes, byteorder='big')
            encrypted_chunk = f_in.read(chunk_size)

            try:
                decrypted_chunk = aesgcm.decrypt(nonce, encrypted_chunk, None)
                f_out.write(decrypted_chunk)
                chunks_written += 1
            except Exception as e:
                raise ValueError("Decryption failed. Incorrect password or corrupted data.") from e
        
        if chunks_written == 0:
            raise ValueError("No encrypted chunks were found inside this file.")
            
        f_out.flush()
        os.fsync(f_out.fileno())

# --- USER INTERFACE LAYER ---
class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AES-256 File Shield")
        self.root.geometry("500x280")
        self.root.resizable(False, False)

        self.file_path = tk.StringVar()
        self.password = tk.StringVar()
        self.mode = tk.StringVar(value="encrypt")

        self.create_widgets()

    def create_widgets(self):
        # File Frame
        file_frame = tk.LabelFrame(self.root, text=" 1. Select File ", padx=10, pady=10)
        file_frame.pack(fill="x", padx=15, pady=10)
        
        tk.Entry(file_frame, textvariable=self.file_path, width=40).pack(side="left", padx=5)
        tk.Button(file_frame, text="Browse...", command=self.browse_file).pack(side="left", padx=5)

        # Settings Frame
        settings_frame = tk.LabelFrame(self.root, text=" 2. Security Settings ", padx=10, pady=10)
        settings_frame.pack(fill="x", padx=15, pady=5)

        tk.Label(settings_frame, text="Password:").grid(row=0, column=0, sticky="w", pady=5)
        tk.Entry(settings_frame, textvariable=self.password, show="*", width=30).grid(row=0, column=1, sticky="w", padx=5, pady=5)

        tk.Label(settings_frame, text="Action:").grid(row=1, column=0, sticky="w", pady=5)
        radio_frame = tk.Frame(settings_frame)
        radio_frame.grid(row=1, column=1, sticky="w", padx=5, pady=5)
        tk.Radiobutton(radio_frame, text="Encrypt File", variable=self.mode, value="encrypt").pack(side="left")
        tk.Radiobutton(radio_frame, text="Decrypt File", variable=self.mode, value="decrypt").pack(side="left", padx=15)

        # Action Button
        self.btn = tk.Button(self.root, text="EXECUTE OPERATION", bg="#2b579a", fg="white", font=("Arial", 10, "bold"), height=2, command=self.process)
        self.btn.pack(fill="x", padx=15, pady=15)

    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.file_path.set(os.path.abspath(filename)) # Force clean absolute paths

    def process(self):
        path = self.file_path.get()
        pwd = self.password.get()
        mode = self.mode.get()

        if not path or not pwd:
            messagebox.showerror("Error", "All fields are required!")
            return

        if not os.path.exists(path):
            messagebox.showerror("Error", "The selected file path does not exist.")
            return

        try:
            if mode == "encrypt":
                dest = path + ".enc"
                encrypt_file(path, dest, pwd)
                messagebox.showinfo("Success", f"File locked successfully!\nCreated:\n{os.path.basename(dest)}")
            else:
                # If file ends in .enc, drop it cleanly, otherwise append .decrypted
                if path.lower().endswith(".enc"):
                    dest = path[:-4] + ".decrypted" + os.path.splitext(path)[1]
                    if dest.endswith(".enc.decrypted"): 
                        dest = path[:-4] + ".decrypted"
                else:
                    dest = path + ".decrypted"

                decrypt_file(path, dest, pwd)
                messagebox.showinfo("Success", f"File unlocked successfully!\nCreated:\n{os.path.basename(dest)}")
        except Exception as e:
            messagebox.showerror("Cryptographic Error", str(e))

if __name__ == "__main__":
    root = tk.Tk()
    app = EncryptionApp(root)
    root.mainloop()