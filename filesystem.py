import os

class FileNode:
    def __init__(self, name, is_dir=False, content=""):
        self.name = name
        self.is_dir = is_dir
        self.content = content
        self.children = {}  # {name: FileNode} if is_dir is True

class MockFilesystem:
    def __init__(self):
        # Create root directory structure
        self.root = FileNode("/", is_dir=True)
        self.cwd_path = ["root"]  # Start in /root
        
        # Build a standard Linux initial folder layout
        self._setup_default_fs()

    def _setup_default_fs(self):
        # /root
        root_dir = FileNode("root", is_dir=True)
        root_dir.children["keys.txt"] = FileNode("keys.txt", content="ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3... backup-server\n")
        root_dir.children["welcome.txt"] = FileNode("welcome.txt", content="ShieldSentry Interactive Sandbox environment.\n")
        self.root.children["root"] = root_dir
        
        # /etc
        etc_dir = FileNode("etc", is_dir=True)
        etc_dir.children["passwd"] = FileNode("passwd", content="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n")
        etc_dir.children["hostname"] = FileNode("hostname", content="ubuntu-server-prod\n")
        self.root.children["etc"] = etc_dir

        # /var
        var_dir = FileNode("var", is_dir=True)
        var_dir.children["log"] = FileNode("log", is_dir=True)
        self.root.children["var"] = var_dir

        # /tmp
        self.root.children["tmp"] = FileNode("tmp", is_dir=True)

    def _get_node(self, path_list):
        """Helper to traverse to a specific node based on path segments"""
        curr = self.root
        for part in path_list:
            if part in curr.children:
                curr = curr.children[part]
            else:
                return None
        return curr

    def get_cwd_str(self):
        return "/" + "/".join(self.cwd_path)

    def resolve_path(self, path):
        """Resolves relative or absolute path strings into segments"""
        if not path:
            return self.cwd_path
        
        parts = [p for p in path.split("/") if p]
        
        if path.startswith("/"):
            resolved = []
        else:
            resolved = list(self.cwd_path)
            
        for part in parts:
            if part == ".":
                continue
            elif part == "..":
                if resolved:
                    resolved.pop()
            else:
                resolved.append(part)
        return resolved

    def cd(self, path):
        if not path or path == "~":
            self.cwd_path = ["root"]
            return True, ""
            
        target_path = self.resolve_path(path)
        node = self._get_node(target_path)
        
        if node and node.is_dir:
            self.cwd_path = target_path
            return True, ""
        elif node and not node.is_dir:
            return False, f"cd: not a directory: {path}"
        else:
            return False, f"cd: no such file or directory: {path}"

    def ls(self, path=""):
        target_path = self.resolve_path(path)
        node = self._get_node(target_path)
        
        if not node:
            return False, f"ls: cannot access '{path}': No such file or directory"
        
        if not node.is_dir:
            return True, node.name
            
        items = list(node.children.keys())
        return True, "  ".join(items)

    def mkdir(self, path):
        if not path:
            return False, "mkdir: missing operand"
            
        target_path = self.resolve_path(path)
        parent_path = target_path[:-1]
        dir_name = target_path[-1]
        
        parent_node = self._get_node(parent_path)
        if not parent_node or not parent_node.is_dir:
            return False, f"mkdir: cannot create directory '{path}': No such file or directory"
            
        if dir_name in parent_node.children:
            return False, f"mkdir: cannot create directory '{path}': File exists"
            
        parent_node.children[dir_name] = FileNode(dir_name, is_dir=True)
        return True, ""

    def touch(self, path):
        if not path:
            return False, "touch: missing file operand"
            
        target_path = self.resolve_path(path)
        parent_path = target_path[:-1]
        file_name = target_path[-1]
        
        parent_node = self._get_node(parent_path)
        if not parent_node or not parent_node.is_dir:
            return False, f"touch: cannot touch '{path}': No such file or directory"
            
        if file_name not in parent_node.children:
            parent_node.children[file_name] = FileNode(file_name, is_dir=False)
        return True, ""

    def write_file(self, path, content, append=False):
        target_path = self.resolve_path(path)
        parent_path = target_path[:-1]
        file_name = target_path[-1]
        
        parent_node = self._get_node(parent_path)
        if not parent_node or not parent_node.is_dir:
            return False, f"cannot write to '{path}': No such directory"
            
        if file_name in parent_node.children:
            node = parent_node.children[file_name]
            if node.is_dir:
                return False, f"cannot write to '{path}': Is a directory"
            if append:
                node.content += content
            else:
                node.content = content
        else:
            parent_node.children[file_name] = FileNode(file_name, is_dir=False, content=content)
            
        return True, ""

    def read_file(self, path):
        target_path = self.resolve_path(path)
        node = self._get_node(target_path)
        
        if not node:
            return False, f"cat: {path}: No such file or directory"
        if node.is_dir:
            return False, f"cat: {path}: Is a directory"
            
        return True, node.content

    def rm(self, path):
        target_path = self.resolve_path(path)
        parent_path = target_path[:-1]
        file_name = target_path[-1]
        
        parent_node = self._get_node(parent_path)
        if not parent_node or file_name not in parent_node.children:
            return False, f"rm: cannot remove '{path}': No such file or directory"
            
        node = parent_node.children[file_name]
        if node.is_dir:
            return False, f"rm: cannot remove '{path}': Is a directory (use rmdir)"
            
        del parent_node.children[file_name]
        return True, ""

    def rmdir(self, path):
        target_path = self.resolve_path(path)
        parent_path = target_path[:-1]
        dir_name = target_path[-1]
        
        parent_node = self._get_node(parent_path)
        if not parent_node or dir_name not in parent_node.children:
            return False, f"rmdir: failed to remove '{path}': No such file or directory"
            
        node = parent_node.children[dir_name]
        if not node.is_dir:
            return False, f"rmdir: failed to remove '{path}': Not a directory"
        if node.children:
            return False, f"rmdir: failed to remove '{path}': Directory not empty"
            
        del parent_node.children[dir_name]
        return True, ""
