import socket
import sys
import threading
import traceback
import paramiko
import os
import logging
import json
import hashlib
import requests
import urllib.parse
import datetime
import database
from filesystem import MockFilesystem

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger("ssh_honeypot")

HOST_KEY_FILE = "server.key"
CONFIG_FILE = "config.json"

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Error loading config: {e}")
    return {
        "honeypot_port": 2222,
        "max_download_size_mb": 10,
        "malware_dir": "captured_malware"
    }

config = load_config()

# Generate an RSA host key if it doesn't exist
if not os.path.exists(HOST_KEY_FILE):
    logger.info("Generating new RSA host key...")
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(HOST_KEY_FILE)
else:
    logger.info("Loading existing RSA host key...")
    host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)

class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.log_id = None
        self.is_shell = False
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.log_id = database.save_login_attempt(self.client_ip, username, password)
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_shell_request(self, channel):
        self.is_shell = True
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_env_request(self, channel, name, value):
        return True

    def check_channel_exec_request(self, channel, command):
        command_str = command.decode("utf-8", errors="ignore")
        logger.info(f"Captured exec command from {self.client_ip}: {command_str}")
        if self.log_id:
            database.save_command(self.log_id, command_str)
        
        self.simulate_exec_response(channel, command_str)
        self.event.set()
        return True

    def simulate_exec_response(self, channel, command):
        cmd = command.strip().split()[0] if command.strip() else ""
        if cmd == "uname":
            channel.send("Linux ubuntu 5.15.0-88-generic #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n")
        elif cmd == "id":
            channel.send("uid=0(root) gid=0(root) groups=0(root)\n")
        elif cmd in ("cat", "head", "tail"):
            if "cpuinfo" in command:
                channel.send("processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 79\nmodel name\t: Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz\nstepping\t: 1\nmhz\t\t: 2300.000\ncache size\t: 46080 KB\n\n")
            elif "version" in command:
                channel.send("Linux version 5.15.0-88-generic (buildd@lcy02-amd64-013) (gcc version 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04) ) #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023\n")
            else:
                channel.send(f"cat: {command.split()[-1] if len(command.split()) > 1 else ''}: No such file or directory\n")
        elif cmd == "lscpu":
            channel.send("Architecture:            x86_64\nCPU op-mode(s):        32-bit, 64-bit\nByte Order:            Little Endian\nAddress sizes:         46 bits physical, 48 bits virtual\nCPU(s):                  1\nOn-line CPU(s) list:   0\n")
        else:
            channel.send(f"bash: {cmd}: command not found\n")
        channel.send_exit_status(0)

def download_file_task(log_id, url):
    if not log_id:
        return
    malware_dir = config.get("malware_dir", "captured_malware")
    max_size_mb = config.get("max_download_size_mb", 10)
    max_bytes = max_size_mb * 1024 * 1024
    
    os.makedirs(malware_dir, exist_ok=True)
    try:
        response = requests.get(url, stream=True, timeout=10)
        if response.status_code == 200:
            file_data = bytearray()
            for chunk in response.iter_content(chunk_size=4096):
                file_data.extend(chunk)
                if len(file_data) > max_bytes:
                    logger.warning(f"Download aborted: file exceeds size limit {max_size_mb}MB")
                    return
            
            sha256 = hashlib.sha256(file_data).hexdigest()
            file_path = os.path.join(malware_dir, sha256)
            
            with open(file_path, "wb") as f:
                f.write(file_data)
                
            database.save_malware(log_id, url, file_path, sha256)
            logger.info(f"Successfully captured malware from {url}. Hash: {sha256}")
    except Exception as e:
        logger.error(f"Error capturing malware file from {url}: {e}")

def get_prompt(fs):
    cwd = fs.get_cwd_str()
    if cwd == "/root":
        return "root@ubuntu:~# "
    elif cwd.startswith("/root/"):
        return f"root@ubuntu:~{cwd[5:]}# "
    return f"root@ubuntu:{cwd}# "

def execute_fake_command(command):
    cmd_parts = command.split()
    cmd = cmd_parts[0] if cmd_parts else ""
    if cmd == "uname":
        if "-a" in command:
            return "Linux ubuntu 5.15.0-88-generic #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n"
        return "Linux\n"
    elif cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\n"
    elif cmd == "sudo":
        return "root is already in the sudoers group. This incident will be reported.\n"
    elif cmd in ("clear", "cls"):
        return "\x1b[2J\x1b[H"
    elif cmd == "help":
        return "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nThese shell commands are defined internally. Type `help' to see this list.\n"
    else:
        return f"bash: {cmd}: command not found\n"

def process_shell_command(command_str, fs, log_id):
    parts = command_str.strip().split()
    if not parts:
        return ""
    
    cmd = parts[0]
    
    if cmd == "cd":
        path = parts[1] if len(parts) > 1 else "~"
        success, err = fs.cd(path)
        return err + "\n" if not success else ""
    elif cmd == "ls":
        args = [p for p in parts[1:] if not p.startswith("-")]
        path = args[0] if args else ""
        success, output = fs.ls(path)
        return output + "\n"
    elif cmd == "pwd":
        return fs.get_cwd_str() + "\n"
    elif cmd == "mkdir":
        if len(parts) < 2:
            return "mkdir: missing operand\n"
        path = parts[1]
        success, err = fs.mkdir(path)
        return err + "\n" if not success else ""
    elif cmd == "touch":
        if len(parts) < 2:
            return "touch: missing file operand\n"
        path = parts[1]
        success, err = fs.touch(path)
        return err + "\n" if not success else ""
    elif cmd == "cat":
        if len(parts) < 2:
            return "cat: missing file operand\n"
        path = parts[1]
        success, output = fs.read_file(path)
        return output + "\n"
    elif cmd == "rm":
        args = [p for p in parts[1:] if not p.startswith("-")]
        if not args:
            return "rm: missing operand\n"
        path = args[0]
        success, err = fs.rm(path)
        return err + "\n" if not success else ""
    elif cmd == "rmdir":
        if len(parts) < 2:
            return "rmdir: missing operand\n"
        path = parts[1]
        success, err = fs.rmdir(path)
        return err + "\n" if not success else ""
    elif cmd == "echo":
        raw_cmd = command_str.strip()
        if ">" in raw_cmd:
            append = ">>" in raw_cmd
            op = ">>" if append else ">"
            echo_part, file_part = raw_cmd.split(op, 1)
            content_parts = echo_part.strip().split()[1:]
            content = " ".join(content_parts)
            if (content.startswith('"') and content.endswith('"')) or (content.startswith("'") and content.endswith("'")):
                content = content[1:-1]
            content += "\n"
            file_path = file_part.strip()
            success, err = fs.write_file(file_path, content, append)
            return err + "\n" if not success else ""
        else:
            content_parts = parts[1:]
            content = " ".join(content_parts)
            if (content.startswith('"') and content.endswith('"')) or (content.startswith("'") and content.endswith("'")):
                content = content[1:-1]
            return content + "\n"
    elif cmd in ("wget", "curl"):
        url = None
        for p in parts[1:]:
            if p.startswith("http://") or p.startswith("https://"):
                url = p
                break
        if not url:
            return f"{cmd}: missing URL\n"
            
        t = threading.Thread(target=download_file_task, args=(log_id, url))
        t.daemon = True
        t.start()
        
        parsed_url = urllib.parse.urlparse(url)
        filename = os.path.basename(parsed_url.path) or "index.html"
        fs.write_file(filename, f"Simulated malware placeholder for {filename}\n")
        
        domain = parsed_url.netloc
        output = f"Connecting to {domain}... connected.\n"
        output += "HTTP request sent, awaiting response... 200 OK\n"
        output += f"Length: 1024 (1.0K) [application/octet-stream]\n"
        output += f"Saving to: '{filename}'\n\n"
        output += f"100%[======================================>] 1,024       --.-KB/s    in 0.05s\n\n"
        output += f"Saved as '{filename}'\n"
        return output
        
    return execute_fake_command(command_str)

def handle_shell(channel, server):
    fs = MockFilesystem()
    try:
        channel.send("\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n\r\n")
        channel.send(" * Documentation:  https://help.ubuntu.com\r\n")
        channel.send(" * Management:     https://landscape.canonical.com\r\n")
        channel.send(" * Support:        https://ubuntu.com/advantage\r\n\r\n")
        channel.send("Last login: Mon Jul  6 10:14:22 2026 from 192.168.1.45\r\n")
        
        prompt = get_prompt(fs)
        channel.send(prompt)
        
        buffer = ""
        while True:
            char = channel.recv(1024)
            if not char:
                break
            
            char_str = char.decode("utf-8", errors="ignore")
            char_str = char_str.replace("\r\n", "\n").replace("\r", "\n")
            
            if "\n" in char_str:
                lines = char_str.split("\n")
                first_line = lines[0]
                command = (buffer + first_line).strip()
                
                channel.send("\r\n")
                if command:
                    logger.info(f"Captured shell command from {server.client_ip}: {command}")
                    if server.log_id:
                        database.save_command(server.log_id, command)
                    
                    if command == "exit":
                        channel.send("logout\r\n")
                        break
                    
                    response = process_shell_command(command, fs, server.log_id)
                    if response:
                        channel.send(response.replace("\n", "\r\n"))
                
                for next_line in lines[1:-1]:
                    cmd = next_line.strip()
                    if cmd:
                        prompt = get_prompt(fs)
                        channel.send(prompt + cmd + "\r\n")
                        logger.info(f"Captured shell command from {server.client_ip}: {cmd}")
                        if server.log_id:
                            database.save_command(server.log_id, cmd)
                        if cmd == "exit":
                            channel.send("logout\r\n")
                            break
                        response = process_shell_command(cmd, fs, server.log_id)
                        if response:
                            channel.send(response.replace("\n", "\r\n"))
                
                buffer = lines[-1]
                prompt = get_prompt(fs)
                channel.send(prompt + buffer)
            
            elif char_str in ("\x7f", "\x08"):
                if len(buffer) > 0:
                    buffer = buffer[:-1]
                    channel.send("\b \b")
            elif ord(char_str[0]) < 32:
                continue
            else:
                buffer += char_str
                channel.send(char_str)
                
    except Exception as e:
        logger.error(f"Error handling shell for {server.client_ip}: {e}")
    finally:
        channel.close()

def start_honeypot(port=None):
    if port is None:
        port = config.get("honeypot_port", 2222)
    database.init_db()
    
    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(("0.0.0.0", port))
        server_socket.listen(100)
        logger.info(f"Honeypot listening on port {port}...")
    except Exception as e:
        logger.error(f"Failed to bind port {port}: {e}")
        sys.exit(1)

    while True:
        try:
            client_socket, client_addr = server_socket.accept()
            client_ip = client_addr[0]
            logger.info(f"Connection attempt from {client_ip}:{client_addr[1]}")
            
            t = threading.Thread(target=handle_connection, args=(client_socket, client_ip))
            t.daemon = True
            t.start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            logger.error(f"Error accepting connection: {e}")

def handle_connection(client_socket, client_ip):
    try:
        transport = paramiko.Transport(client_socket)
        host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)
        transport.add_server_key(host_key)
        
        server = HoneypotServer(client_ip)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException:
            logger.warning(f"SSH negotiation failed for {client_ip}")
            return
            
        chan = transport.accept(20)
        if chan is None:
            logger.warning(f"No channel opened by {client_ip} after login.")
            transport.close()
            return
            
        server.event.wait(10)
        if not server.event.is_set():
            logger.warning(f"No shell/exec request from {client_ip}")
            chan.close()
            transport.close()
            return
            
        if server.is_shell:
            handle_shell(chan, server)
            
    except Exception as e:
        logger.exception(f"Exception handling connection for {client_ip}: {e}")
    finally:
        try:
            transport.close()
        except:
            pass

if __name__ == "__main__":
    start_honeypot()
