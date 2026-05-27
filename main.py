import tkinter as tk
from tkinter import ttk, messagebox
import re
import math
import random
import string
import hashlib
import sqlite3
import pyperclip

# =============================
# DATABASE
# =============================

conn = sqlite3.connect("passwords.db")
cursor = conn.cursor()

cursor.execute('''
CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password_hash TEXT UNIQUE
)
''')

conn.commit()

# =============================
# COMMON PASSWORDS
# =============================

try:
    with open("common_passwords.txt", "r") as f:
        COMMON_PASSWORDS = set(line.strip() for line in f)
except:
    COMMON_PASSWORDS = set()

# =============================
# FUNCTIONS
# =============================

def calculate_entropy(password):
    charset = 0

    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[^A-Za-z0-9]", password):
        charset += 32

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)
    return round(entropy, 2)


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def is_reused(password_hash):
    cursor.execute(
        "SELECT * FROM password_history WHERE password_hash=?",
        (password_hash,)
    )
    return cursor.fetchone() is not None


def save_password(password_hash):
    try:
        cursor.execute(
            "INSERT INTO password_history(password_hash) VALUES(?)",
            (password_hash,)
        )
        conn.commit()
    except:
        pass


def generate_password():
    chars = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(random.choice(chars) for _ in range(18))

    password_entry.delete(0, tk.END)
    password_entry.insert(0, password)


def copy_password():
    password = password_entry.get()

    if password:
        pyperclip.copy(password)
        messagebox.showinfo("Copied", "Password copied successfully")


def toggle_password():
    if password_entry.cget('show') == '*':
        password_entry.config(show='')
        show_btn.config(text='Hide')
    else:
        password_entry.config(show='*')
        show_btn.config(text='Show')


def analyze_password():
    password = password_entry.get()

    if not password:
        messagebox.showwarning("Warning", "Please enter a password")
        return

    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters")

    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Add numbers")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 2
    else:
        feedback.append("Add special symbols")

    entropy = calculate_entropy(password)

    if password.lower() in COMMON_PASSWORDS:
        strength = "VERY WEAK"
        progress['value'] = 10
        strength_color = '#ff1e56'
        feedback.append("Common password detected")

    elif entropy > 60:
        strength = "VERY STRONG"
        progress['value'] = 100
        strength_color = '#00ff99'

    elif entropy > 45:
        strength = "STRONG"
        progress['value'] = 75
        strength_color = '#00ffaa'

    elif entropy > 30:
        strength = "MEDIUM"
        progress['value'] = 50
        strength_color = '#ffcc00'

    else:
        strength = "WEAK"
        progress['value'] = 25
        strength_color = '#ff4444'

    hashed = hash_password(password)

    reused = is_reused(hashed)

    if reused:
        feedback.append("Password was used previously")
    else:
        save_password(hashed)

    result_label.config(
        text=f"Strength: {strength}\nEntropy: {entropy}\nScore: {score}/7",
        fg=strength_color
    )

    feedback_box.delete("1.0", tk.END)

    if reused:
        feedback_box.insert(tk.END, "⚠ Password reuse detected\n\n")

    if feedback:
        for item in feedback:
            feedback_box.insert(tk.END, f"• {item}\n")
    else:
        feedback_box.insert(tk.END, "✓ Excellent secure password")


# =============================
# GUI WINDOW
# =============================

root = tk.Tk()
root.title("Cyber Password Strength Analyzer")
root.geometry("900x650")
root.configure(bg="#0d1117")
root.resizable(False, False)

# =============================
# STYLE
# =============================

style = ttk.Style()
style.theme_use('clam')

style.configure(
    "Cyber.Horizontal.TProgressbar",
    troughcolor="#1f2937",
    background="#00ff99",
    thickness=20,
    bordercolor="#1f2937"
)

# =============================
# HEADER
# =============================

header = tk.Label(
    root,
    text="ADVANCED PASSWORD SECURITY ANALYZER",
    font=("Consolas", 24, "bold"),
    bg="#0d1117",
    fg="#00ffff"
)

header.pack(pady=25)

sub = tk.Label(
    root,
    text="Cybersecurity Password Intelligence Tool",
    font=("Arial", 12),
    bg="#0d1117",
    fg="#9ca3af"
)

sub.pack()

# =============================
# MAIN FRAME
# =============================

main_frame = tk.Frame(
    root,
    bg="#161b22",
    bd=2,
    relief="ridge"
)

main_frame.pack(pady=30, padx=40, fill="both", expand=True)

# =============================
# PASSWORD INPUT
# =============================

input_label = tk.Label(
    main_frame,
    text="ENTER PASSWORD",
    font=("Consolas", 14, "bold"),
    bg="#161b22",
    fg="#00ffff"
)

input_label.pack(pady=(30, 10))

entry_frame = tk.Frame(main_frame, bg="#161b22")
entry_frame.pack()

password_entry = tk.Entry(
    entry_frame,
    width=40,
    font=("Arial", 18),
    bg="#0d1117",
    fg="white",
    insertbackground="white",
    relief="flat",
    show="*"
)

password_entry.grid(row=0, column=0, padx=10, ipady=8)

show_btn = tk.Button(
    entry_frame,
    text="Show",
    command=toggle_password,
    bg="#2563eb",
    fg="white",
    font=("Arial", 10, "bold"),
    relief="flat",
    padx=15
)

show_btn.grid(row=0, column=1)

# =============================
# BUTTONS
# =============================

button_frame = tk.Frame(main_frame, bg="#161b22")
button_frame.pack(pady=25)

analyze_btn = tk.Button(
    button_frame,
    text="Analyze",
    command=analyze_password,
    bg="#00ffff",
    fg="black",
    font=("Arial", 12, "bold"),
    width=16,
    relief="flat",
    pady=10
)

analyze_btn.grid(row=0, column=0, padx=15)

generate_btn = tk.Button(
    button_frame,
    text="Generate Password",
    command=generate_password,
    bg="#00ff99",
    fg="black",
    font=("Arial", 12, "bold"),
    width=18,
    relief="flat",
    pady=10
)

generate_btn.grid(row=0, column=1, padx=15)

copy_btn = tk.Button(
    button_frame,
    text="Copy",
    command=copy_password,
    bg="#f59e0b",
    fg="black",
    font=("Arial", 12, "bold"),
    width=12,
    relief="flat",
    pady=10
)

copy_btn.grid(row=0, column=2, padx=15)

# =============================
# PROGRESS BAR
# =============================

progress = ttk.Progressbar(
    main_frame,
    style="Cyber.Horizontal.TProgressbar",
    orient="horizontal",
    length=600,
    mode="determinate"
)

progress.pack(pady=20)

# =============================
# RESULT SECTION
# =============================

result_label = tk.Label(
    main_frame,
    text="",
    font=("Consolas", 18, "bold"),
    bg="#161b22",
    fg="white",
    justify="left"
)

result_label.pack(pady=15)

# =============================
# FEEDBACK BOX
# =============================

feedback_title = tk.Label(
    main_frame,
    text="SECURITY FEEDBACK",
    font=("Consolas", 14, "bold"),
    bg="#161b22",
    fg="#00ffff"
)

feedback_title.pack(pady=(15, 10))

feedback_box = tk.Text(
    main_frame,
    height=8,
    width=70,
    font=("Arial", 12),
    bg="#0d1117",
    fg="#e5e7eb",
    insertbackground="white",
    relief="flat",
    padx=15,
    pady=15
)

feedback_box.pack(pady=10)

# =============================
# FOOTER
# =============================

footer = tk.Label(
    root,
    text="Python Cybersecurity Project",
    font=("Arial", 10),
    bg="#0d1117",
    fg="#6b7280"
)

footer.pack(pady=10)

root.mainloop()
