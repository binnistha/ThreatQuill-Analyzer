from utils.ssh_helper import run_ssh_command

process = run_ssh_command("whoami")

for line in process.stdout:
    print(line.strip())

process.wait()
print("SSH test successful")