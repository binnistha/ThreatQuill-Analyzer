import tkinter as tk
from tkinter import messagebox
import dashboard

def main():
    window = tk.Tk()
    window.title("ThreatQuill Analyzer - Login")
    window.state("zoomed")
    window.configure(bg="#f1f5f9")

    username_var = tk.StringVar()
    password_var = tk.StringVar()

    # -------------------- title --------------------
    title = tk.Label(
        window,
        text="ThreatQuill Analyzer",
        font=("Arial", 26, "bold"),
        bg="white",
        fg="#1e293b"
    )
    title.pack(pady=40)

    # -------------------- login frame --------------------
    frame = tk.Frame(window, bg="#f1f5f9", padx=30, pady=30)
    frame.pack()

    # username
    tk.Label(frame, text="Username", font=("Arial", 12),
             bg="#f1f5f9", fg="#1e293b").grid(row=0, column=0, sticky="w")

    username_entry = tk.Entry(frame, textvariable=username_var, width=30, font=("Arial", 12))
    username_entry.grid(row=1, column=0, pady=8)

    # password
    tk.Label(frame, text="Password", font=("Arial", 12),
             bg="#f1f5f9", fg="#1e293b").grid(row=2, column=0, sticky="w")

    password_entry = tk.Entry(frame, textvariable=password_var, show="*", width=30, font=("Arial", 12))
    password_entry.grid(row=3, column=0, pady=8)

    # message
    message_label = tk.Label(frame, text="", bg="#f1f5f9", fg="red", font=("Arial", 11))
    message_label.grid(row=4, column=0, pady=5)

    # -------------------- login function --------------------
    def handle_login():
        user = username_var.get().strip()
        pwd = password_var.get().strip()

        if user == "" or pwd == "":
            message_label.config(text="Enter username and password")
            return

        if user == "binni" and pwd == "binnilogin":
            message_label.config(text="Login successful", fg="green")
            window.after(500, lambda: open_dashboard(user))
        else:
            message_label.config(text="Invalid credentials", fg="red")

    def open_dashboard(user):
        window.destroy()
        dashboard.open_dashboard(user)

    # -------------------- forgot password --------------------
    def forgot_password():
        messagebox.showinfo(
            "Password Reset",
            "Please contact the system administrator to reset your password."
    )

    # -------------------- buttons --------------------
    login_btn = tk.Button(
        frame,
        text="Login",
        command=handle_login,
        width=20,
        bg="#2563eb",
        fg="white",
        font=("Arial", 12, "bold")
    )
    login_btn.grid(row=5, column=0, pady=15)

    forgot_btn = tk.Button(
        frame,
        text="Forgot Password?",
        command=forgot_password,
        bg="#f1f5f9",
        fg="#2563eb",
        bd=0,
        font=("Arial", 10, "underline"),
        cursor="hand2"
    )
    forgot_btn.grid(row=6, column=0)

    username_entry.focus()
    window.mainloop()


if __name__ == "__main__":
    main()