
import paramiko


class SSHProcess:
    def __init__(self, ssh, stdout, channel):
        self.ssh = ssh
        self.stdout = stdout
        self.channel = channel

    def wait(self):
        exit_code = self.channel.recv_exit_status()
        self.ssh.close()
        return exit_code


def run_ssh_command(command):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    ssh.connect(
        hostname="192.168.153.143",
        username="kali",
        password="kalii"
    )

    stdin, stdout, stderr = ssh.exec_command(command)
    return SSHProcess(ssh, stdout, stdout.channel)
