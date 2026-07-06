import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import crypto_engine  # Imports your script above

class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AES-256 Secure File Crypt")
        self.root.geometry("450x250")
        self.root.resizable(False, False)

        # Variables
        self.file_path = tk.StringVar()
        self.password = tk.StringVar()
        self.mode = tk.StringVar(value="encrypt")

        # Layout UI
        self.create_widgets()

    def create_widgets(self):
        # File Selector
        tk.Label(self.root, text="Select File:", font=("Arial", 10, "bold")).grid(row=0, column=0, padx=10, pady=15, sticky="w")
        tk.Entry(self.root, textvariable=self.file_path, width=30).grid(row=0, column=1, padx=5, pady=15)
        tk.Button(self.root, text="Browse", command=self.browse_file).grid(row=0, column=2, padx=5, pady=15)

        # Password Input
        tk.Label(self.root, text="Password:", font=("Arial", 10, "bold")).grid(row=1, column=0, padx=10, pady=10, sticky="w")
        tk.Entry(self.root, textvariable=self.password, show="*", width=30).grid(row=1, column=1, padx=5, pady=10)

        # Action Mode Toggle
        tk.Label(self.root, text="Operation:", font=("Arial", 10, "bold")).grid(row=2, column=0, padx=10, pady=10, sticky="w")
        frame = tk.Frame(self.root)
        frame.grid(row=2, column=1, sticky="w")
        tk.Radiobutton(frame, text="Encrypt", variable=self.mode, value="encrypt").pack(side="left", padx=5)
        tk.Radiobutton(frame, text="Decrypt", variable=self.mode, value="decrypt").pack(side="left", padx=5)

        # Execute Button
        self.run_btn = tk.Button(self.root, text="Process File", bg="#107c41", fg="white", font=("Arial", 11, "bold"), width=20, command=self.process_file)
        self.run_btn.grid(row=3, column=0, columnspan=3, pady=25)

    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.file_path.set(filename)

    def process_file(self):
        path = self.file_path.get()
        pwd = self.password.get()
        mode = self.mode.get()

        if not path or not pwd:
            messagebox.showerror("Error", "Please select a file and enter a password.")
            return

        try:
            if mode == "encrypt":
                dest = path + ".enc"
                crypto_engine.encrypt_file(path, dest, pwd)
                messagebox.showinfo("Success", f"File encrypted successfully!\nSaved to: {dest}")
            else:
                if path.endswith(".enc"):
                    dest = path.replace(".enc", ".decrypted")
                else:
                    dest = path + ".decrypted"
                
                crypto_engine.decrypt_file(path, dest, pwd)
                messagebox.showinfo("Success", f"File decrypted successfully!\nSaved to: {dest}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

if __name__ == "__main__":
    root = tk.Tk()
    app = EncryptionApp(root)
    root.mainloop()